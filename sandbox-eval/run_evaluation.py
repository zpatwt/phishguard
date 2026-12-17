#!/usr/bin/env python3
"""PhishGuard 标准评测集端到端评测（离线可重复运行）。

用法：
    .venv/bin/python sandbox-eval/run_evaluation.py [--out evaluation-report.json]
    .venv/bin/python sandbox-eval/run_evaluation.py --coverage   # 只看规则覆盖摘要

输出：混淆矩阵、检出率、误报率、P50/P95 单封耗时、各样本判定明细、规则覆盖
`coverage: {triggered, total, missing}`。

黑名单维度（R-BL-001 / R-BL-002）需要 blacklists 才能触发。评测在**内存中**给规则包
注入一份评测专用黑名单（取值来自 manifest 的 `blacklists` 字段），不会修改
`shared/rules.json` 的默认 blacklists，也不影响其他样本的预期结果。
"""
from __future__ import annotations

import argparse
import copy
import json
import statistics
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

BASE = Path(__file__).resolve().parent
REPO_ROOT = BASE.parent
CLIENT_ROOT = REPO_ROOT / "client-agent"
if str(CLIENT_ROOT) not in sys.path:
    sys.path.insert(0, str(CLIENT_ROOT))

from phishguard.pipeline import scan_bytes  # noqa: E402
from phishguard.rules_engine import load_rules  # noqa: E402

TZ8 = timezone(timedelta(hours=8))


def evaluation_rules(rules_pkg: dict, manifest: dict) -> dict:
    """评测专用规则包副本：在内存里合并 manifest 声明的黑名单。

    `shared/rules.json` 的默认 `blacklists.sender_domains` / `attachment_sha256` 保持空表，
    黑名单只在评测/测试时注入，避免污染默认规则包。
    """
    pkg = copy.deepcopy(rules_pkg)
    bl = pkg.setdefault("blacklists", {})
    extra = manifest.get("blacklists") or {}
    for key in ("sender_domains", "attachment_sha256"):
        merged = list(bl.get(key) or [])
        for value in extra.get(key) or []:
            value = str(value).lower()
            if value and value not in merged:
                merged.append(value)
        bl[key] = merged
    return pkg


def rule_coverage(rules_pkg: dict, details: list[dict]) -> dict:
    """规则覆盖：评测期实际命中过的规则 / 规则总数 / 未命中列表。"""
    all_ids = [r["id"] for r in rules_pkg.get("rules", [])]
    triggered: set[str] = set()
    for d in details:
        triggered.update(d.get("got_rules") or [])
    hit = [rid for rid in all_ids if rid in triggered]
    missing = [rid for rid in all_ids if rid not in triggered]
    return {
        "triggered": len(hit),
        "total": len(all_ids),
        "missing": missing,
        "triggered_rules": hit,
    }


def _print_coverage(cov: dict) -> None:
    print(f"规则覆盖: {cov['triggered']}/{cov['total']}")
    if cov["missing"]:
        print(f"未覆盖规则({len(cov['missing'])}): {'、'.join(cov['missing'])}")
    else:
        print("未覆盖规则: 无（21/21 全覆盖）")


def main() -> int:
    ap = argparse.ArgumentParser(description="PhishGuard 标准评测集端到端评测")
    ap.add_argument("--dataset", default=str(BASE / "dataset"), help="评测集目录（含 manifest.json）")
    ap.add_argument("--out", default=str(BASE / "evaluation-report.json"), help="报告输出路径")
    ap.add_argument("--coverage", action="store_true", help="只打印规则覆盖摘要（triggered/total/missing）")
    args = ap.parse_args()

    dataset = Path(args.dataset)
    manifest_path = dataset / "manifest.json"
    if not manifest_path.exists():
        print(f"评测集清单不存在: {manifest_path}", file=sys.stderr)
        print("请先运行: python3 sandbox-eval/generate_dataset.py", file=sys.stderr)
        return 2
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    base_rules = load_rules(REPO_ROOT / "shared" / "rules.json")
    rules = evaluation_rules(base_rules, manifest)

    if args.coverage and args.out and Path(args.out).exists():
        # --coverage 模式下若已有报告，可以直接读报告里的 coverage，无需重跑
        existing = json.loads(Path(args.out).read_text(encoding="utf-8"))
        if existing.get("coverage") and existing.get("rules_version") == base_rules.get("version"):
            print("=== PhishGuard 规则覆盖摘要（来自已有报告） ===")
            print(f"报告: {args.out}（generated_at {existing.get('generated_at')}）")
            _print_coverage(existing["coverage"])
            return 0 if not existing["coverage"]["missing"] else 1

    tp = fp = tn = fn = 0
    crashes = 0
    durations: list[float] = []
    details = []
    for s in manifest["samples"]:
        path = dataset / s["file"]
        if not path.exists():
            print(f"[SKIP] 样本不存在: {path}（请先运行 generate_dataset.py）")
            continue
        raw = path.read_bytes()
        t0 = time.perf_counter()
        try:
            out = scan_bytes(raw, rules, client_id="pg-dev-eval0001", ingest_source="eml_import")
            elapsed = time.perf_counter() - t0
            durations.append(elapsed)
            if s["category"] == "malformed":
                rule_ok = out.state == "FAILED" if s["id"] == "X-02" else out.state in ("SCANNED", "QUEUED")
                details.append({
                    "id": s["id"], "category": s["category"], "expected_outcome": s["expected"].get("outcome"),
                    "state": out.state, "fail_stage": out.fail_stage, "skipped_oversize": out.skipped_oversize,
                    "ok": bool(rule_ok), "elapsed_ms": round(elapsed * 1000, 1),
                })
                continue
            predicted_alert = out.state == "QUEUED"
            is_malicious = s["category"] == "malicious"
            if is_malicious and predicted_alert:
                tp += 1
            elif is_malicious and not predicted_alert:
                fn += 1
            elif (not is_malicious) and predicted_alert:
                fp += 1
            else:
                tn += 1
            exp = s["expected"]
            got_rules = out.verdict.rule_ids if out.verdict else []
            got_score = out.verdict.risk_score if out.verdict else None
            got_level = out.verdict.risk_level if out.verdict else None
            ok = got_rules == exp["rules"] and got_score == exp["risk_score"] and got_level == exp["risk_level"]
            details.append({
                "id": s["id"], "category": s["category"], "predicted": out.state,
                "expected_level": exp["risk_level"], "got_level": got_level,
                "expected_score": exp["risk_score"], "got_score": got_score,
                "expected_rules": exp["rules"], "got_rules": got_rules, "ok": ok,
                "elapsed_ms": round(elapsed * 1000, 1),
            })
        except Exception as exc:  # noqa: BLE001
            crashes += 1
            details.append({"id": s["id"], "category": s["category"], "error": f"{type(exc).__name__}: {exc}", "ok": False})

    durations_sorted = sorted(durations)

    def pct(p: float) -> float:
        if not durations_sorted:
            return 0.0
        idx = min(len(durations_sorted) - 1, max(0, int(round((p / 100) * (len(durations_sorted) - 1)))))
        return durations_sorted[idx]

    malicious_total = tp + fn
    normal_total = fp + tn
    coverage = rule_coverage(base_rules, details)
    # 「一告警多规则」统计：恶意样本平均命中条数 + 多规则命中占比
    malicious_details = [d for d in details if d.get("category") == "malicious" and d.get("got_rules") is not None]
    hit_counts = [len(d["got_rules"]) for d in malicious_details]
    multi_rule = sum(1 for c in hit_counts if c >= 2)
    report = {
        "generated_at": datetime.now(TZ8).isoformat(timespec="seconds"),
        "rules_version": base_rules.get("version", "v1.0.0"),
        "samples": len(details),
        "confusion_matrix": {"TP": tp, "FN": fn, "FP": fp, "TN": tn},
        "detection_rate": round(tp / malicious_total, 4) if malicious_total else None,
        "false_positive_rate": round(fp / normal_total, 4) if normal_total else None,
        "malicious_total": malicious_total,
        "normal_total": normal_total,
        "crashes": crashes,
        "timing_ms": {
            "mean": round(statistics.mean(durations) * 1000, 1) if durations else 0,
            "p50": round(pct(50) * 1000, 1),
            "p95": round(pct(95) * 1000, 1),
            "max": round(max(durations) * 1000, 1) if durations else 0,
        },
        "coverage": coverage,
        "multi_rule_hits": {
            "malicious_samples": len(malicious_details),
            "avg_rules_per_malicious": round(sum(hit_counts) / len(hit_counts), 2) if hit_counts else 0,
            "multi_rule_samples": multi_rule,
            "multi_rule_ratio": round(multi_rule / len(hit_counts), 4) if hit_counts else None,
        },
        "blacklists_applied": {
            "sender_domains": rules["blacklists"].get("sender_domains", []),
            "attachment_sha256": rules["blacklists"].get("attachment_sha256", []),
            "note": "评测期内存注入；shared/rules.json 的默认 blacklists 保持空表",
        },
        "acceptance": {
            "malicious_detected_ge_16_of_18": tp >= 16,
            "false_positive_le_1_of_10": fp <= 1,
            "crashes_eq_0": crashes == 0,
            "rule_coverage_21_of_21": coverage["missing"] == [],
        },
        "details": details,
    }
    out_path = Path(args.out)
    out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    if args.coverage:
        print("=== PhishGuard 规则覆盖摘要 ===")
        print(f"报告: {out_path}（generated_at {report['generated_at']}）")
        _print_coverage(coverage)
        return 0 if not coverage["missing"] else 1

    print("=== PhishGuard 标准评测集结果 ===")
    print(f"样本: {report['samples']} | 恶意 {malicious_total} | 正常 {normal_total}")
    print(f"混淆矩阵: TP={tp} FN={fn} FP={fp} TN={tn}")
    print(f"检出率: {tp}/{malicious_total} = {report['detection_rate']} | 误报率: {fp}/{normal_total} = {report['false_positive_rate']} | 崩溃: {crashes}")
    print(f"耗时(ms): mean={report['timing_ms']['mean']} p50={report['timing_ms']['p50']} p95={report['timing_ms']['p95']} max={report['timing_ms']['max']}")
    print(f"一告警多规则: 恶意平均命中 {report['multi_rule_hits']['avg_rules_per_malicious']} 条/封，"
          f"多规则命中 {multi_rule}/{len(hit_counts)} 封")
    print(f"验收: {report['acceptance']}")
    bad = [d for d in details if not d.get("ok", False)]
    if bad:
        print("未通过样本:")
        for d in bad:
            print("  ", d)
    print(f"报告已写入: {out_path}")
    return 0 if all(report["acceptance"].values()) and not bad else 1


if __name__ == "__main__":
    raise SystemExit(main())
