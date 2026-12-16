"""PhishGuard 客户端命令行：scan / import / lookup / sync-rules / deliver / daily。"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

from .egress import check_template
from .pipeline import DEFAULT_CLIENT_ID, scan_eml_file
from .rules_engine import load_rules
from .store import LocalStore

REPO_ROOT = Path(__file__).resolve().parents[2]


def _print(obj) -> None:
    print(json.dumps(obj, ensure_ascii=False, indent=2, default=str))


def _rule_summary(outcome) -> dict:
    v = outcome.verdict
    return {
        "local_case_id": outcome.local_case_id,
        "state": outcome.state,
        "risk_level": v.risk_level if v else None,
        "risk_score": v.risk_score if v else None,
        "sum_weights": v.sum_weights if v else None,
        "override_floor": v.override_floor if v else None,
        "rules": v.rule_ids if v else [],
        "evidences": v.evidences if v else [],
        "blocked_stage": outcome.blocked_stage,
        "fail_stage": outcome.fail_stage,
        "skipped_oversize": outcome.skipped_oversize,
    }


def cmd_scan(args) -> int:
    rules = load_rules(args.rules)
    p = Path(args.path)
    if not p.exists():
        print(f"文件不存在: {p}", file=sys.stderr)
        return 2
    out = scan_eml_file(str(p), rules, client_id=args.client_id)
    _print(_rule_summary(out))
    return 0


def _collect_eml(paths: list[str], recursive: bool) -> list[Path]:
    files: list[Path] = []
    for raw in paths:
        p = Path(raw)
        if p.is_dir():
            it = p.rglob("*.eml") if recursive else p.glob("*.eml")
            files.extend(sorted(it))
        else:
            files.append(p)
    return files


def cmd_import(args) -> int:
    store = LocalStore(args.db)
    try:
        found = _collect_eml(args.paths, args.recursive)
        results = []
        for f in found:
            try:
                res = store.process_file(f, account_alias=args.account, client_id=args.client_id,
                                         ingest_source="eml_import")
            except Exception as exc:  # noqa: BLE001
                res = {"file": str(f), "state": "FAILED", "error": f"{type(exc).__name__}: {exc}"}
            results.append(res)
        _print({"total": len(results), "results": results})
    finally:
        store.close()
    return 0


def cmd_lookup(args) -> int:
    store = LocalStore(args.db)
    try:
        row = store.lookup(args.local_case_id)
        if row is None:
            print("未找到本机定位号记录", file=sys.stderr)
            return 1
        # 解析证据 JSON 供显示
        try:
            row["evidences"] = json.loads(row.pop("evidences_json") or "[]")
        except Exception:
            pass
        _print(row)
    finally:
        store.close()
    return 0


def _server_url(s: str) -> str:
    return s.rstrip("/")


def cmd_sync_rules(args) -> int:
    import httpx
    from jsonschema import Draft202012Validator, FormatChecker

    store = LocalStore(args.db)
    try:
        headers = {"X-Agent-Token": args.token}
        cached = store.conn.execute("SELECT version, sha256, etag FROM rule_cache WHERE id=1").fetchone()
        if cached:
            headers["If-None-Match"] = cached["etag"] or f'"{cached["version"]}"'
        r = httpx.get(f"{_server_url(args.server)}/api/v1/rules/latest", headers=headers, timeout=15.0)
        if r.status_code == 304:
            print(json.dumps({"result": "not_modified", "version": cached["version"] if cached else None}, ensure_ascii=False))
            return 0
        if r.status_code != 200:
            print(f"规则同步失败: HTTP {r.status_code} {r.text[:200]}", file=sys.stderr)
            return 1
        pkg = r.json()
        schema = json.loads((REPO_ROOT / "shared" / "schemas" / "rules_package.schema.json").read_text(encoding="utf-8"))
        errs = list(Draft202012Validator(schema, format_checker=FormatChecker()).iter_errors(pkg))
        if errs:
            print(f"规则包校验失败: {errs[0].message}", file=sys.stderr)
            return 1
        body = {"rules": pkg.get("rules"), "blacklists": pkg.get("blacklists")}
        canonical = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        calc = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        if pkg.get("sha256") and pkg["sha256"] != calc:
            print("规则包摘要校验失败，拒绝切换", file=sys.stderr)
            return 1
        store.conn.execute(
            "INSERT INTO rule_cache (id, version, sha256, etag, payload_json, updated_at) VALUES (1, ?, ?, ?, ?, datetime('now'))"
            " ON CONFLICT(id) DO UPDATE SET version=excluded.version, sha256=excluded.sha256, etag=excluded.etag,"
            " payload_json=excluded.payload_json, updated_at=excluded.updated_at",
            (pkg["version"], calc, r.headers.get("ETag") or f'"{pkg["version"]}"', json.dumps(pkg, ensure_ascii=False)),
        )
        store.conn.commit()
        print(json.dumps({"result": "updated", "version": pkg["version"], "sha256": calc}, ensure_ascii=False))
        return 0
    finally:
        store.close()


def cmd_deliver(args) -> int:
    import httpx

    store = LocalStore(args.db)
    try:
        queued = store.list_queued()
        sent = 0
        for item in queued:
            payload = item["payload"]
            if not payload:
                continue
            r = httpx.post(
                f"{_server_url(args.server)}/api/v1/alerts",
                headers={"X-Agent-Token": args.token},
                json=payload,
                timeout=15.0,
            )
            if r.status_code in (200, 201):
                store.mark_reported(item["local_case_id"])
                sent += 1
            elif r.status_code in (401, 403):
                print(f"上报被拒绝（{r.status_code}）：请检查 Token 是否已吊销或账号停用", file=sys.stderr)
                break
            elif r.status_code == 422:
                print(f"服务端 Schema 拒绝: {r.text[:200]}", file=sys.stderr)
                break
            else:
                print(f"上报失败 {r.status_code}: {r.text[:200]}", file=sys.stderr)
                break
        _print({"queued_total": len(queued), "reported": sent})
        return 0
    finally:
        store.close()


def cmd_daily(args) -> int:
    import httpx

    store = LocalStore(args.db)
    try:
        row = store.daily_counts(args.date)
        if not row:
            _print({"result": "no_counts"})
            return 0
        payload = {
            "client_id": args.client_id,
            "date": row["date"],
            "scanned_total": row["scanned_total"],
            "low": row["low"],
            "medium": row["medium"],
            "high": row["high"],
        }
        r = httpx.post(
            f"{_server_url(args.server)}/api/v1/stats/daily",
            headers={"X-Agent-Token": args.token},
            json=payload,
            timeout=15.0,
        )
        if r.status_code == 200:
            store.conn.execute("UPDATE daily_local_counts SET reported_at=datetime('now') WHERE date=?", (row["date"],))
            store.conn.commit()
        _print({"status_code": r.status_code, "response": r.json() if r.headers.get("content-type", "").startswith("application/json") else r.text})
        return 0 if r.status_code == 200 else 1
    finally:
        store.close()


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="phishguard", description="PhishGuard 本地邮件安全客户端")
    ap.add_argument("--db", default=str(Path.home() / ".phishguard" / "phishguard.sqlite3"), help="本地 SQLite 路径")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("scan", help="扫描单封 .eml 并输出评分摘要（不落库）")
    sp.add_argument("path")
    sp.add_argument("--rules", default=None)
    sp.add_argument("--client-id", default=DEFAULT_CLIENT_ID)
    sp.set_defaults(func=cmd_scan)

    ip = sub.add_parser("import", help="导入单封或目录 .eml 到本地队列（离线模式）")
    ip.add_argument("paths", nargs="+")
    ip.add_argument("--recursive", action="store_true")
    ip.add_argument("--account", default="local")
    ip.add_argument("--client-id", default=DEFAULT_CLIENT_ID)
    ip.set_defaults(func=cmd_import)

    lp = sub.add_parser("lookup", help="按本机定位号反查原信位置与本地证据链")
    lp.add_argument("local_case_id")
    lp.set_defaults(func=cmd_lookup)

    sr = sub.add_parser("sync-rules", help="条件拉取规则包（60 秒周期任务调用）")
    sr.add_argument("--server", required=True)
    sr.add_argument("--token", required=True)
    sr.set_defaults(func=cmd_sync_rules)

    dl = sub.add_parser("deliver", help="补报本地待报（QUEUED）脱敏告警")
    dl.add_argument("--server", required=True)
    dl.add_argument("--token", required=True)
    dl.set_defaults(func=cmd_deliver)

    da = sub.add_parser("daily", help="上报本地每日扫描计数（仅数字，无域名）")
    da.add_argument("--server", required=True)
    da.add_argument("--token", required=True)
    da.add_argument("--date", default=None)
    da.add_argument("--client-id", default=DEFAULT_CLIENT_ID)
    da.set_defaults(func=cmd_daily)
    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    return int(args.func(args) or 0)


if __name__ == "__main__":
    raise SystemExit(main())
