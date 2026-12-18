"""PhishGuard 客户端命令行。

无参数运行 `phishguard` → 交互面板（仅 TTY）；非 TTY 打印 usage 直接退出，不挂脚本。
子命令：run（一键）/ init / doctor / scan / import / imap / lookup / sync-rules / deliver / daily。
常规使用只需三步：init（粘贴绑定信息）→ run <目录>（同步规则+导入+上报+日计数）。
"""
from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any

from . import config as cfgmod
from . import doctor as doctormod
from . import tui
from .egress import check_template
from .imap_client import ImapConfig, ReadOnlyImap
from .pipeline import DEFAULT_CLIENT_ID, scan_eml_file
from .rules_engine import load_rules
from .store import LocalStore, read_cached_rules

REPO_ROOT = Path(__file__).resolve().parents[2]
VERSION = "1.0.0"
DEFAULT_IMAP_PORT = 993
DEFAULT_IMAP_FOLDER = "INBOX"
DEFAULT_IMAP_LIMIT = 20

EXAMPLES = """\
示例：
  phishguard init                         粘贴一次绑定信息，写入 ~/.phishguard/config.json
  phishguard run inbox/                   一键跑完：同步规则 → 导入 → 上报 → 日计数
  phishguard                              无参数 → 交互面板（脚本/管道下自动打印用法）
  phishguard doctor                       体检配置 / DB / 服务端 / Token / 规则 / 队列
  phishguard scan mail.eml                扫描单封 .eml，只输出评分摘要（不落库）
  phishguard import inbox/                导入目录下全部 .eml 到本地队列
  phishguard imap --host imap.163.com --ssl --user you@163.com
                                          在线拉取 INBOX 新邮件（一次性，非循环；只读 EXAMINE，不标已读）
  phishguard imap --host imap.qq.com --ssl --user you@qq.com --limit 5 --folder INBOX
  phishguard lookup PG-7A3B-20261215-0042 按本机定位号反查证据链
  phishguard sync-rules / deliver / daily 分步命令（run 已包含，可单独调用）
"""


class CliError(Exception):
    """命令行可预期错误：带人话提示与退出码，不打堆栈。"""

    def __init__(self, message: str, code: int = 2):
        super().__init__(message)
        self.code = code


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


# --------------------------------------------------------------------------
# 取值：命令行显式参数 > 环境变量 > 配置文件 > 默认值
# --------------------------------------------------------------------------
def _db(args) -> str:
    return cfgmod.resolve_db(getattr(args, "db", None))


def _server(args) -> str | None:
    return cfgmod.resolve_server(getattr(args, "server", None))


def _token(args) -> str | None:
    return cfgmod.resolve_token(getattr(args, "token", None))


def _client_id(args) -> str:
    return cfgmod.resolve_client_id(getattr(args, "client_id", None), default=DEFAULT_CLIENT_ID) or DEFAULT_CLIENT_ID


def _imap_host(args) -> str | None:
    return cfgmod.resolve_imap_host(getattr(args, "host", None))


def _imap_port(args, default: int = DEFAULT_IMAP_PORT) -> int:
    """端口：显式 --port > PHISHGUARD_IMAP_PORT > config.json imap_port > default（--ssl 993，否则 143）。"""
    explicit = getattr(args, "port", None)
    if explicit is not None:
        return int(explicit)
    return cfgmod.resolve_imap_port(None, default=default)


def _imap_user(args) -> str | None:
    return cfgmod.resolve_imap_user(getattr(args, "user", None))


def _imap_password(args) -> str | None:
    return cfgmod.resolve_imap_password(getattr(args, "password", None))


def _imap_folder(args) -> str:
    return cfgmod.resolve_imap_folder(getattr(args, "folder", None))


def _imap_account(args) -> str | None:
    """账号别名：显式 --account 优先；未给时由调用方回退 local（不把明文邮箱写进本地库）。"""
    return getattr(args, "account", None) or None


def _need(value: str | None, what: str, hint: str) -> str:
    if not value:
        raise CliError(f"缺少{what}。{hint}", 2)
    return value


def _http_call(fn, *args, **kwargs):
    """把 httpx 网络异常收敛成 CliError（人话提示，不打印堆栈）。"""
    import httpx

    try:
        return fn(*args, **kwargs)
    except httpx.HTTPError as exc:
        raise CliError(f"网络请求失败：{type(exc).__name__}: {exc}", 1) from exc


# --------------------------------------------------------------------------
# 子命令
# --------------------------------------------------------------------------
def cmd_scan(args) -> int:
    # --rules 显式指定优先；否则优先用本机 sync-rules 缓存的规则包，最后才用仓库自带
    rules = load_rules(args.rules) if getattr(args, "rules", None) else (
        read_cached_rules(_db(args)) or load_rules())
    p = Path(args.path)
    if not p.exists():
        raise CliError(f"文件不存在: {p}（检查路径，或先运行生成评测集的命令）", 2)
    if not p.is_file():
        raise CliError(f"不是文件: {p}（scan 只扫单封 .eml，批量请用 import）", 2)
    out = scan_eml_file(str(p), rules, client_id=_client_id(args))
    _print(_rule_summary(out))
    return 0


def _collect_eml(paths: list[str], recursive: bool = True) -> list[Path]:
    """收集 .eml。目录默认递归（--no-recursive 可关）。"""
    files: list[Path] = []
    for raw in paths:
        p = Path(raw)
        if p.is_dir():
            it = p.rglob("*.eml") if recursive else p.glob("*.eml")
            files.extend(sorted(it))
        else:
            if not p.exists():
                raise CliError(f"路径不存在: {p}（批量导入请传文件或目录）", 2)
            files.append(p)
    return files


def cmd_import(args) -> int:
    db = _db(args)
    store = LocalStore(db)
    try:
        found = _collect_eml(args.paths, args.recursive)
        if not found:
            print(f"没有找到 .eml 文件（{', '.join(args.paths)}）", file=sys.stderr)
            return 1
        results = []
        for f in found:
            try:
                res = store.process_file(
                    f, account_alias=args.account, client_id=_client_id(args), ingest_source="eml_import",
                )
            except Exception as exc:  # noqa: BLE001
                res = {"file": str(f), "state": "FAILED", "error": f"{type(exc).__name__}: {exc}"}
            results.append(res)
        _print({"total": len(results), "db": db, "results": results})
    finally:
        store.close()
    return 0


# --------------------------------------------------------------------------
# 在线 IMAP 一次拉取
# --------------------------------------------------------------------------
def cmd_imap(args) -> int:
    """在线 IMAP 一次拉取：EXAMINE 只读 → UID SEARCH → BODY.PEEK[] → scan_bytes → 入本地库。"""
    host = _need(_imap_host(args), "IMAP 服务器地址",
                 "加 --host imap.163.com（QQ 邮箱 imap.qq.com；本地沙箱 --host 127.0.0.1），"
                 "或设 PHISHGUARD_IMAP_HOST / 写进 ~/.phishguard/config.json 的 imap_host")
    user = _need(_imap_user(args), "邮箱账号",
                 "加 --user you@example.com，或设 PHISHGUARD_IMAP_USER / 配置文件 imap_user")
    password = _imap_password(args)
    if not password:
        # 口令不进命令行的常见做法：TTY 下交互输入（不回显），非 TTY 直接报缺
        if sys.stdin.isatty():
            password = getpass.getpass("IMAP 密码/授权码（输入不回显）: ")
        if not password:
            raise CliError(
                "缺少 IMAP 密码/授权码。加 --password，或设 PHISHGUARD_IMAP_PASSWORD / 配置文件 imap_password"
                "（163/QQ 填授权码，不是网页登录密码）", 2)
    limit = args.limit
    if limit is not None and limit < 0:
        raise CliError("--limit 不能为负数（缺省 20；0 表示不限制）", 2)
    folder = _imap_folder(args)
    account_alias = _imap_account(args) or "local"
    use_ssl = bool(args.ssl)
    port = _imap_port(args, default=DEFAULT_IMAP_PORT if use_ssl else 143)

    db = _db(args)
    try:
        out = _imap_fetch_once(
            host=host, port=port, use_ssl=use_ssl, starttls=not use_ssl,
            verify_cert=not args.no_verify_cert, user=user, password=password,
            send_id=bool(args.send_id), timeout=args.timeout, folder=folder,
            account_alias=account_alias, client_id=_client_id(args), db=db, limit=limit,
        )
    except CliError:
        raise
    except Exception as exc:  # noqa: BLE001 —— 网络/SSL/IMAP 协议异常收敛成人话，不打堆栈
        raise CliError(f"IMAP 拉取失败（{host}:{port}）：{type(exc).__name__}: {exc}", 1) from exc
    _print(out)
    return 0


def _imap_fetch_once(
    *,
    host: str,
    port: int,
    use_ssl: bool,
    starttls: bool,
    verify_cert: bool,
    user: str,
    password: str,
    send_id: bool,
    timeout: int,
    folder: str,
    account_alias: str,
    client_id: str,
    db: str,
    limit: int | None = None,
) -> dict:
    """在线 IMAP 一次拉取核心：连接 → 只读 EXAMINE → 水位 → BODY.PEEK[] → scan_bytes → 本地库。"""
    cfg = ImapConfig(host=host, port=port, use_ssl=use_ssl, starttls=starttls,
                     verify_cert=verify_cert, user=user, password=password,
                     timeout=timeout, send_id=send_id or host.endswith("163.com"))
    client = ReadOnlyImap(cfg)
    store = LocalStore(db)
    try:
        try:
            client.connect()
        except Exception as exc:  # noqa: BLE001
            raise CliError(
                f"IMAP 连接/登录失败（{host}:{port}）：{type(exc).__name__}: {exc}。"
                "检查服务器地址/端口、邮箱账号与授权码（163/QQ 用授权码且需在网页开启 IMAP 服务），"
                "TLS 可用 --ssl（IMAPS 直连）或默认 STARTTLS；本地自签沙箱加 --no-verify-cert", 1) from exc
        try:
            return _imap_pull(client, store, folder=folder, account_alias=account_alias,
                              client_id=client_id, db=db, host=host, port=port, limit=limit)
        finally:
            client.close()
    finally:
        store.close()


def _imap_pull(client, store, *, folder, account_alias, client_id, db, host, port, limit) -> dict:
    """拉取主循环：按水位增量拉取、逐封只读 FETCH、扫描入本地库并推进水位。"""
    uidvalidity = int(client.examine(folder) or 0)
    wm = store.get_watermark(account_alias, folder)
    last_uid = 0
    watermark_reset = False
    if wm:
        if uidvalidity and int(wm["uidvalidity"]) == uidvalidity:
            last_uid = int(wm["last_uid"])
        else:
            watermark_reset = True  # UIDVALIDITY 变更 → 旧水位作废，从头重建

    # 水位为 0 时用 search_uids("ALL")，否则只取 > 水位的 UID（imap_client.search_uids_after 同逻辑）
    raw_uids = client.search_uids_after(last_uid) if last_uid > 0 else client.search_uids("ALL")
    uids = sorted(int(u) for u in raw_uids)
    if limit:
        uids = uids[-limit:]  # 只取最新的 limit 封；limit=0/None 表示不限制
    rules_pkg = store.cached_rules_pkg() or load_rules()
    stats = {"fetched": 0, "new": 0, "duplicate": 0, "queued": 0, "blocked": 0,
             "low": 0, "failed": 0, "fetch_failed": 0}
    results: list[dict] = []
    last_processed = last_uid
    for uid in uids:
        raw = client.fetch_peek(uid)
        if raw is None:
            stats["fetch_failed"] += 1
            results.append({"uid": uid, "state": "FETCH_FAILED"})
            continue
        stats["fetched"] += 1
        res = store.process_imap_bytes(
            raw, account_alias=account_alias, client_id=client_id, ingest_source="imap_poll",
            folder=folder, uidvalidity=uidvalidity, uid=uid, rules_pkg=rules_pkg,
        )
        results.append(res)
        if res.get("duplicate"):
            stats["duplicate"] += 1
        else:
            stats["new"] += 1
            st = res.get("state")
            if st == "QUEUED":
                stats["queued"] += 1
            elif st == "BLOCKED":
                stats["blocked"] += 1
            elif st == "FAILED":
                stats["failed"] += 1
            elif res.get("risk_level") == "LOW":
                stats["low"] += 1
        store.set_watermark(account_alias, folder, uidvalidity, uid)
        last_processed = uid
    if not uids or last_processed != last_uid:
        store.set_watermark(account_alias, folder, uidvalidity, last_processed)
    return {
        "account": account_alias,
        "host": host,
        "port": port,
        "folder": folder,
        "uidvalidity": uidvalidity,
        "watermark": {"last_uid_before": last_uid, "last_uid": last_processed,
                      "reset": watermark_reset},
        "candidates": len(uids),
        **stats,
        "db": db,
        "results": results,
    }


def cmd_lookup(args) -> int:
    db = _db(args)
    store = LocalStore(db)
    try:
        row = store.lookup(args.local_case_id)
        if row is None:
            raise CliError(
                f"未找到本机定位号 {args.local_case_id}（库 {db}）；"
                "确认定位号来自 `import`/`scan` 的输出，或检查 --db", 1)
        # 解析证据 JSON 供显示
        try:
            row["evidences"] = json.loads(row.pop("evidences_json") or "[]")
        except Exception:
            pass
        _print(row)
    finally:
        store.close()
    return 0


def cmd_sync_rules(args) -> int:
    server = _need(_server(args), "服务端地址", "运行 `phishguard init`，或加 --server http://127.0.0.1:8000")
    token = _need(_token(args), "Token", "运行 `phishguard init`，或加 --token <Agent Token>")
    _print(_sync_rules_core(server, token, _db(args)))
    return 0


def cmd_deliver(args) -> int:
    server = _need(_server(args), "服务端地址", "运行 `phishguard init`，或加 --server http://127.0.0.1:8000")
    token = _need(_token(args), "Token", "运行 `phishguard init`，或加 --token <Agent Token>")
    _print(_deliver_core(server, token, _db(args)))
    return 0


def cmd_daily(args) -> int:
    server = _need(_server(args), "服务端地址", "运行 `phishguard init`，或加 --server http://127.0.0.1:8000")
    token = _need(_token(args), "Token", "运行 `phishguard init`，或加 --token <Agent Token>")
    out = _daily_core(server, token, _db(args), _client_id(args), args.date)
    _print(out)
    if out.get("result") == "no_counts":
        return 0
    return 0 if out.get("status_code") == 200 else 1


def _sync_rules_core(server: str, token: str, db: str) -> dict:
    """拉规则包（同步版本）。返回 {result, version} 或抛 CliError。"""
    import httpx
    from jsonschema import Draft202012Validator, FormatChecker

    store = LocalStore(db)
    try:
        headers = {"X-Agent-Token": token}
        cached = store.conn.execute("SELECT version, sha256, etag FROM rule_cache WHERE id=1").fetchone()
        if cached:
            headers["If-None-Match"] = cached["etag"] or f'"{cached["version"]}"'
        r = _http_call(httpx.get, f"{server}/api/v1/rules/latest", headers=headers, timeout=15.0)
        if r.status_code == 304:
            return {"result": "not_modified", "version": cached["version"] if cached else None}
        if r.status_code in (401, 403):
            raise CliError(f"规则同步被拒绝（HTTP {r.status_code}）：Token 可能已吊销或账号已停用", 1)
        if r.status_code != 200:
            raise CliError(f"规则同步失败: HTTP {r.status_code} {r.text[:200]}", 1)
        pkg = r.json()
        schema = json.loads(
            (REPO_ROOT / "shared" / "schemas" / "rules_package.schema.json").read_text(encoding="utf-8"))
        errs = list(Draft202012Validator(schema, format_checker=FormatChecker()).iter_errors(pkg))
        if errs:
            raise CliError(f"规则包校验失败: {errs[0].message}", 1)
        body = {"rules": pkg.get("rules"), "blacklists": pkg.get("blacklists")}
        canonical = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        calc = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        if pkg.get("sha256") and pkg["sha256"] != calc:
            raise CliError("规则包摘要校验失败，拒绝切换", 1)
        store.conn.execute(
            "INSERT INTO rule_cache (id, version, sha256, etag, payload_json, updated_at)"
            " VALUES (1, ?, ?, ?, ?, datetime('now'))"
            " ON CONFLICT(id) DO UPDATE SET version=excluded.version, sha256=excluded.sha256,"
            " etag=excluded.etag, payload_json=excluded.payload_json, updated_at=excluded.updated_at",
            (pkg["version"], calc, r.headers.get("ETag") or f'"{pkg["version"]}"',
             json.dumps(pkg, ensure_ascii=False)),
        )
        store.conn.commit()
        return {"result": "updated", "version": pkg["version"], "sha256": calc}
    finally:
        store.close()


def _deliver_core(server: str, token: str, db: str) -> dict:
    """把 QUEUED 告警上报服务端，返回 {queued_total, reported}。"""
    import httpx

    store = LocalStore(db)
    try:
        queued = store.list_queued()
        sent = 0
        for item in queued:
            payload = item["payload"]
            if not payload:
                continue
            r = _http_call(
                httpx.post,
                f"{server}/api/v1/alerts",
                headers={"X-Agent-Token": token},
                json=payload,
                timeout=15.0,
            )
            if r.status_code in (200, 201):
                store.mark_reported(item["local_case_id"])
                sent += 1
            elif r.status_code in (401, 403):
                raise CliError(f"上报被拒绝（{r.status_code}）：请检查 Token 是否已吊销或账号停用", 1)
            elif r.status_code == 422:
                raise CliError(f"服务端 Schema 拒绝: {r.text[:200]}", 1)
            else:
                raise CliError(f"上报失败 {r.status_code}: {r.text[:200]}", 1)
        return {"queued_total": len(queued), "reported": sent}
    finally:
        store.close()


def _daily_core(server: str, token: str, db: str, client_id: str, date: str | None) -> dict:
    """上报每日扫描计数，返回 {status_code, response}。"""
    import httpx

    store = LocalStore(db)
    try:
        row = store.daily_counts(date)
        if not row:
            return {"result": "no_counts"}
        payload = {
            "client_id": client_id,
            "date": row["date"],
            "scanned_total": row["scanned_total"],
            "low": row["low"],
            "medium": row["medium"],
            "high": row["high"],
        }
        r = _http_call(
            httpx.post,
            f"{server}/api/v1/stats/daily",
            headers={"X-Agent-Token": token},
            json=payload,
            timeout=15.0,
        )
        if r.status_code == 200:
            store.conn.execute(
                "UPDATE daily_local_counts SET reported_at=datetime('now') WHERE date=?", (row["date"],))
            store.conn.commit()
        return {"status_code": r.status_code,
                "response": r.json() if r.headers.get("content-type", "").startswith("application/json") else r.text}
    finally:
        store.close()


def cmd_run(args) -> int:
    """一键：同步规则 → 导入 → 上报 → 日计数（用户不用再记四条命令）。"""
    server = _need(_server(args), "服务端地址", "运行 `phishguard init`，或加 --server http://127.0.0.1:8000")
    token = _need(_token(args), "Token", "运行 `phishguard init`，或加 --token <Agent Token>")
    db = _db(args)
    cid = _client_id(args)

    steps: list[tuple[str, str]] = []

    # 1) 规则：失败不直接中断，后面还能用本地缓存继续（但记一笔）
    try:
        r = _sync_rules_core(server, token, db)
        steps.append(("规则", f"{r['result']} {r.get('version') or ''}".strip()))
    except CliError as exc:
        steps.append(("规则", f"失败：{exc}"))
        _print_human(steps)
        return exc.code

    # 2) 导入
    if args.paths:
        store = LocalStore(db)
        try:
            found = _collect_eml(args.paths, True)
            if not found:
                steps.append(("导入", "没有找到 .eml"))
            else:
                stats = {"total": 0, "queued": 0, "blocked": 0, "low": 0, "failed": 0, "duplicate": 0}
                for f in found:
                    try:
                        res = store.process_file(f, account_alias=args.account, client_id=cid, ingest_source="eml_import")
                    except Exception as exc:  # noqa: BLE001
                        res = {"state": "FAILED", "error": str(exc)}
                    stats["total"] += 1
                    if res.get("duplicate"):
                        stats["duplicate"] += 1
                    st = res.get("state")
                    if st == "QUEUED":
                        stats["queued"] += 1
                    elif st == "BLOCKED":
                        stats["blocked"] += 1
                    elif st == "FAILED":
                        stats["failed"] += 1
                    elif res.get("risk_level") == "LOW":
                        stats["low"] += 1
                steps.append(("导入", f"{stats['total']} 封：待报 {stats['queued']} / 拦截 {stats['blocked']} / 低危 {stats['low']} / 失败 {stats['failed']} / 重复 {stats['duplicate']}"))
        finally:
            store.close()

    # 3) 上报
    try:
        d = _deliver_core(server, token, db)
        steps.append(("上报", f"{d['reported']}/{d['queued_total']} 封"))
    except CliError as exc:
        steps.append(("上报", f"失败：{exc}"))
        _print_human(steps)
        return exc.code

    # 4) 日计数
    code = 0
    try:
        daily = _daily_core(server, token, db, cid, getattr(args, "date", None))
        if daily.get("result") == "no_counts":
            steps.append(("日计数", "无计数"))
        elif daily.get("status_code") == 200:
            steps.append(("日计数", "已上报"))
        else:
            steps.append(("日计数", f"失败：HTTP {daily.get('status_code')}"))
            code = 1
    except CliError as exc:
        steps.append(("日计数", f"失败：{exc}"))
        code = exc.code

    _print_human(steps)
    return code


def _print_human(steps: list[tuple[str, str]]) -> None:
    print("PhishGuard 一键跑：")
    for name, detail in steps:
        print(f"  · {name}: {detail}")


def _parse_binding_block(text: str) -> dict:
    """解析 Web「复制绑定信息」的文本：client_id=pg-dev-xxxx / token=xxxx（每行一个，也可空格分）。"""
    out: dict[str, str] = {}
    for part in text.replace("\n", " ").split():
        if "=" in part:
            k, _, v = part.partition("=")
            k = k.strip().lower()
            v = v.strip()
            if k in ("client_id", "client-id", "clientid") and v:
                out["client_id"] = v
            elif k in ("token", "agent_token") and v:
                out["token"] = v
    return out


def cmd_init(args) -> int:
    """写 ~/.phishguard/config.json（0600）。无 Flag 时进交互向导。"""
    cfg_path = cfgmod.default_config_path()
    existing = cfgmod.load_config(cfg_path)
    interactive = not any([args.server, args.client_id, args.token, getattr(args, "db", None)])

    if interactive and sys.stdin.isatty():
        print("PhishGuard 初始化（回车沿用方括号里的默认值）")
        print("  提示：可直接粘贴 Web「复制绑定信息」的整段（client_id=... / token=...）")
        values = dict(existing)
        if not values.get("server_url"):
            values["server_url"] = "http://127.0.0.1:8000"
        if not values.get("db"):
            values["db"] = str(cfgmod.default_db_path())
        prompts = [
            ("server_url", "服务端地址", values.get("server_url", "")),
            ("client_id", "client_id（或直接粘贴整段绑定信息）", values.get("client_id", "")),
            ("token", "设备 Token（粘贴一次，仅写入本机文件）", values.get("token", "")),
            ("db", "本地 DB 路径", values.get("db", "")),
        ]
        pasted: set[str] = set()
        for key, label, default in prompts:
            if key in pasted:
                continue
            shown = default if key != "token" else ("已配置（回车保留）" if default else "")
            answer = input(f"  {label} [{shown}]: ").strip()
            if not answer:
                continue
            if key == "client_id" and ("token=" in answer or "client_id=" in answer):
                parsed = _parse_binding_block(answer)
                if parsed.get("client_id"):
                    values["client_id"] = parsed["client_id"]
                if parsed.get("token"):
                    values["token"] = parsed["token"]
                    pasted.add("token")
                continue
            values[key] = answer
    elif interactive:
        raise CliError(
            "当前不是交互终端，无法运行初始化向导。请带参数运行，例如：\n"
            "  phishguard init --server http://127.0.0.1:8000 --client-id pg-dev-xxxxxxxx --token <Token>",
            2,
        )
    else:
        values = dict(existing)
        if args.server:
            values["server_url"] = args.server
        if args.client_id:
            values["client_id"] = args.client_id
        if args.token:
            values["token"] = args.token
        if getattr(args, "db", None):
            values["db"] = args.db

    if not values.get("server_url"):
        raise CliError("没有 server URL。加 --server http://127.0.0.1:8000 后重试", 2)
    path = cfgmod.save_config(values, cfg_path)
    print(f"已写入配置: {path}（权限 600）")
    print(f"  server_url : {values.get('server_url')}")
    print(f"  client_id  : {values.get('client_id') or '（未设置）'}")
    print(f"  token      : {'已设置' if values.get('token') else '（未设置）'}")
    print(f"  db         : {values.get('db')}")
    print("接下来：phishguard doctor 体检，然后 import / scan 均可省略 --db/--server/--token。")
    return 0


def _render_checks(checks: list[doctormod.Check], out=None) -> None:
    out = out or sys.stdout
    icons = {doctormod.PASS: "✓", doctormod.WARN: "!", doctormod.FAIL: "✗"}
    print("PhishGuard doctor 体检结果：", file=out)
    for c in checks:
        print(f"  {icons.get(c.status, '-')} [{c.status}] {c.name}: {c.detail}", file=out)
    failed = [c for c in checks if c.status == doctormod.FAIL]
    warn = [c for c in checks if c.status == doctormod.WARN]
    if failed:
        print(f"\n有 {len(failed)} 项失败：先按上面提示处理，再跑一次 `phishguard doctor`。", file=out)
    elif warn:
        print(f"\n全部通过，但有 {len(warn)} 项提醒（不阻塞使用）。", file=out)
    else:
        print("\n全部通过，可以开始 scan / import。", file=out)


def cmd_doctor(args) -> int:
    cfg_path = cfgmod.default_config_path()
    cfg = cfgmod.load_config(cfg_path)
    checks, code = doctormod.run_doctor(
        cfg=cfg,
        cfg_path=cfg_path,
        db_path=Path(_db(args)),
        server=_server(args),
        token=_token(args),
    )
    if args.json:
        _print({"ok": code == 0, "checks": [c.as_dict() for c in checks]})
    else:
        _render_checks(checks)
    return code


# --------------------------------------------------------------------------
# 交互面板（AC-C1）
# --------------------------------------------------------------------------
def _pending_queue(db: str) -> int:
    try:
        if not Path(db).exists():
            return 0
        store = LocalStore(db)
        try:
            rows = store.list_queued()
        finally:
            store.close()
        return len(rows)
    except Exception:  # noqa: BLE001 面板状态条不能因为库坏了挂掉
        return 0


def _status(db: str) -> dict:
    version = None
    try:
        if Path(db).exists():
            store = LocalStore(db)
            try:
                row = store.conn.execute("SELECT version FROM rule_cache WHERE id=1").fetchone()
                version = row["version"] if row else None
            finally:
                store.close()
    except Exception:  # noqa: BLE001
        version = None
    return {
        "server": cfgmod.resolve_server(),
        "rules_version": version,
        "queued": _pending_queue(db),
        "db": db,
    }


def _panel_actions(args, db: str, parser: argparse.ArgumentParser) -> dict[str, Any]:
    def a_run() -> int:
        path = input("要一键处理的 .eml 路径或目录（回车只做同步+上报+日计数）: ").strip()
        argv = ["run", *([path] if path else [])]
        return main(argv)

    def a_scan() -> int:
        path = input("要扫描的 .eml 路径: ").strip()
        if not path:
            print("已取消（没填路径）。")
            return 0
        return main(["scan", path, *(["--db", db] if db else [])])

    def a_import() -> int:
        path = input("要导入的 .eml 路径或目录: ").strip()
        if not path:
            print("已取消（没填路径）。")
            return 0
        return main(["import", path, "--db", db])

    def a_deliver() -> int:
        return main(["deliver"])

    def a_rules() -> int:
        return main(["sync-rules"])

    def a_doctor() -> int:
        return main(["doctor"])

    def a_help() -> int:
        parser.print_help()
        return 0

    return {
        "1": a_run, "run": a_run, "一键": a_run,
        "2": a_scan, "scan": a_scan,
        "3": a_doctor, "doctor": a_doctor,
        "4": a_help, "?": a_help, "help": a_help, "ls": a_help,
        "import": a_import, "deliver": a_deliver, "sync-rules": a_rules,
    }


def run_interactive(args, parser: argparse.ArgumentParser) -> int:
    db = _db(args)
    return tui.run_panel(
        status_provider=lambda: _status(db),
        actions=_panel_actions(args, db, parser),
    )


# --------------------------------------------------------------------------
# 参数解析
# --------------------------------------------------------------------------
def _add_common(sp: argparse.ArgumentParser, *, db: bool = True) -> None:
    if db:
        # default=SUPPRESS：子命令没写 --db 时不覆盖全局 `phishguard --db X <子命令>` 的值
        sp.add_argument("--db", default=argparse.SUPPRESS,
                        help=f"本地 SQLite 路径（缺省读配置文件，再缺省 {cfgmod.default_db_path()}）")


def _add_agent(sp: argparse.ArgumentParser) -> None:
    sp.add_argument("--server", default=None, help="服务端地址（缺省读配置文件 / PHISHGUARD_SERVER_URL）")
    sp.add_argument("--token", default=None, help="Agent Token（缺省读配置文件 / PHISHGUARD_TOKEN）")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="phishguard",
        description="PhishGuard 本地邮件安全客户端",
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("--version", "-V", action="version", version=f"phishguard {VERSION}")
    ap.add_argument("--db", default=None,
                    help=f"本地 SQLite 路径（缺省读配置文件，再缺省 {cfgmod.default_db_path()}）")
    sub = ap.add_subparsers(dest="cmd", metavar="<子命令>")

    ip = sub.add_parser(
        "init", help="写配置文件 ~/.phishguard/config.json（交互向导 / 参数二选一）",
        description="初始化本机配置。无参数且在 TTY 下进入交互向导，也支持全用 flag 非交互写入。",
        epilog=EXAMPLES, formatter_class=argparse.RawDescriptionHelpFormatter)
    ip.add_argument("--server", default=None, help="服务端地址，如 http://127.0.0.1:8000")
    ip.add_argument("--client-id", default=None, help="设备 client_id（pg-dev-xxxxxxxx）")
    ip.add_argument("--token", default=None, help="设备 Token（只写入本机配置，权限 600）")
    _add_common(ip)
    ip.set_defaults(func=cmd_init)

    rp = sub.add_parser(
        "run", help="一键跑完：同步规则 → 导入 → 上报 → 日计数",
        description="日常只用这一条：拉规则、导入 .eml、上报待报告警、报每日计数。",
        epilog=EXAMPLES, formatter_class=argparse.RawDescriptionHelpFormatter)
    rp.add_argument("paths", nargs="*", help=".eml 文件或目录（可多个；省略则只做同步+上报+日计数）")
    rp.add_argument("--date", default=None, help="日计数日期 YYYY-MM-DD（缺省今天）")
    rp.add_argument("--account", default="local", help="账号别名（仅本地记录）")
    rp.add_argument("--client-id", default=None, help=f"设备 client_id（缺省读配置 / {DEFAULT_CLIENT_ID}）")
    _add_agent(rp)
    _add_common(rp)
    rp.set_defaults(func=cmd_run)

    dp = sub.add_parser(
        "doctor", help="体检配置 / DB / 服务端 / Token / 规则版本 / 待报队列",
        description="逐项体检并给出人话结论；全部通过退出码 0，有失败退出码 1。",
        epilog=EXAMPLES, formatter_class=argparse.RawDescriptionHelpFormatter)
    dp.add_argument("--json", action="store_true", help="输出 JSON（便于脚本消费）")
    _add_agent(dp)
    _add_common(dp)
    dp.set_defaults(func=cmd_doctor)

    sp = sub.add_parser(
        "scan", help="扫描单封 .eml 并输出评分摘要（不落库）",
        description="只解析与评分单封 .eml，不写库、不联网。",
        epilog=EXAMPLES, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp.add_argument("path", help=".eml 文件路径")
    sp.add_argument("--rules", default=None, help="规则包路径（缺省 shared/rules.json）")
    sp.add_argument("--client-id", default=None, help=f"设备 client_id（缺省 {DEFAULT_CLIENT_ID}）")
    _add_common(sp)
    sp.set_defaults(func=cmd_scan)

    impp = sub.add_parser(
        "import", help="导入单封或目录 .eml 到本地队列（离线模式）",
        description="把 .eml 送进本地队列：中高危入待报（QUEUED），低危只累计计数，畸形记 FAILED。",
        epilog=EXAMPLES, formatter_class=argparse.RawDescriptionHelpFormatter)
    impp.add_argument("paths", nargs="+", help=".eml 文件或目录（可多个）")
    impp.add_argument("--recursive", action="store_true", default=True, help="递归子目录（默认开启）")
    impp.add_argument("--no-recursive", dest="recursive", action="store_false", help="不递归子目录")
    impp.add_argument("--account", default="local", help="账号别名（仅本地记录）")
    impp.add_argument("--client-id", default=None, help=f"设备 client_id（缺省 {DEFAULT_CLIENT_ID}）")
    _add_common(impp)
    impp.set_defaults(func=cmd_import)

    imp = sub.add_parser(
        "imap", help="在线 IMAP 一次拉取：只读 EXAMINE → BODY.PEEK[] → 本地扫描入队",
        description="从在线邮箱一次性增量拉取新邮件（只读 EXAMINE + BODY.PEEK[]，不改变已读状态）："
                    "按 (账号别名, 文件夹) 的 UIDVALIDITY/UID 水位拉取，逐封 scan_bytes 后写入本地库。",
        epilog=EXAMPLES, formatter_class=argparse.RawDescriptionHelpFormatter)
    imp.add_argument("--host", default=None,
                     help="IMAP 服务器（缺省读 PHISHGUARD_IMAP_HOST / 配置 imap_host），如 imap.163.com")
    imp.add_argument("--port", type=int, default=None,
                     help=f"端口（缺省读 PHISHGUARD_IMAP_PORT / 配置 imap_port，再缺省 --ssl 用 {DEFAULT_IMAP_PORT}，否则 143）")
    imp.add_argument("--ssl", action="store_true", help="IMAPS 直连（163/QQ 用这个）；不加则 STARTTLS")
    imp.add_argument("--no-verify-cert", action="store_true", help="不校验证书（仅本地自签沙箱用）")
    imp.add_argument("--user", default=None,
                     help="邮箱账号（缺省读 PHISHGUARD_IMAP_USER / 配置 imap_user）")
    imp.add_argument("--password", default=None,
                     help="密码/授权码（缺省读 PHISHGUARD_IMAP_PASSWORD / 配置 imap_password；"
                          "TTY 下不给会交互输入，建议别写在命令行）")
    imp.add_argument("--folder", default=None,
                     help=f"文件夹（缺省读 PHISHGUARD_IMAP_FOLDER / 配置 imap_folder，再缺省 {DEFAULT_IMAP_FOLDER}）")
    imp.add_argument("--limit", type=int, default=DEFAULT_IMAP_LIMIT,
                     help=f"本次最多处理最新 N 封（缺省 {DEFAULT_IMAP_LIMIT}；0 表示不限制）")
    imp.add_argument("--account", default="local", help="账号别名（本地水位与记录用，不存明文邮箱）")
    imp.add_argument("--timeout", type=int, default=20, help="IMAP 超时秒数（缺省 20）")
    imp.add_argument("--send-id", action="store_true", help="登录后发送 RFC 2971 ID（163 自动发送）")
    imp.add_argument("--client-id", default=None, help=f"设备 client_id（缺省 {DEFAULT_CLIENT_ID}）")
    _add_common(imp)
    imp.set_defaults(func=cmd_imap)

    lp = sub.add_parser(
        "lookup", help="按本机定位号反查原信位置与本地证据链",
        description="定位号来自 import / scan 输出（PG-XXXX-YYYYMMDD-NNNN）。",
        epilog=EXAMPLES, formatter_class=argparse.RawDescriptionHelpFormatter)
    lp.add_argument("local_case_id", help="本机定位号")
    _add_common(lp)
    lp.set_defaults(func=cmd_lookup)

    sr = sub.add_parser(
        "sync-rules", help="条件拉取规则包（60 秒周期任务调用）",
        description="带 If-None-Match 条件拉取规则包：304 不变更，200 且校验通过后切换。",
        epilog=EXAMPLES, formatter_class=argparse.RawDescriptionHelpFormatter)
    _add_agent(sr)
    _add_common(sr)
    sr.set_defaults(func=cmd_sync_rules)

    dl = sub.add_parser(
        "deliver", help="补报本地待报（QUEUED）脱敏告警",
        description="把本地 QUEUED 的脱敏告警按幂等键上报服务端，成功则标记 REPORTED。",
        epilog=EXAMPLES, formatter_class=argparse.RawDescriptionHelpFormatter)
    _add_agent(dl)
    _add_common(dl)
    dl.set_defaults(func=cmd_deliver)

    da = sub.add_parser(
        "daily", help="上报本地每日扫描计数（仅数字，无域名）",
        description="把某天的本地扫描计数（scanned_total/low/medium/high）报到服务端。",
        epilog=EXAMPLES, formatter_class=argparse.RawDescriptionHelpFormatter)
    da.add_argument("--date", default=None, help="日期 YYYY-MM-DD（缺省今天）")
    da.add_argument("--client-id", default=None, help=f"设备 client_id（缺省 {DEFAULT_CLIENT_ID}）")
    _add_agent(da)
    _add_common(da)
    da.set_defaults(func=cmd_daily)
    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    argv = list(sys.argv[1:]) if argv is None else list(argv)

    # 无参数：TTY 进交互面板；非 TTY（脚本 / 管道）打印 usage 直接退出，绝不挂住。
    if not argv:
        if sys.stdin.isatty() and sys.stdout.isatty():
            return int(run_interactive(argparse.Namespace(db=None), ap) or 0)
        ap.print_help()
        return 0

    args = ap.parse_args(argv)
    if getattr(args, "func", None) is None:
        if sys.stdin.isatty() and sys.stdout.isatty():
            return int(run_interactive(args, ap) or 0)
        ap.print_help()
        return 0

    try:
        return int(args.func(args) or 0)
    except CliError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return exc.code
    except KeyboardInterrupt:
        print("\n已取消。", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
