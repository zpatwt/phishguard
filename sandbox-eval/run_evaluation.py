#!/usr/bin/env python3
"""PhishGuard 标准评测集端到端评测（离线可重复运行）。

用法：.venv/bin/python sandbox-eval/run_evaluation.py [--out evaluation-report.json]
输出：混淆矩阵、检出率、误报率、P50/P95 单封耗时、各样本判定明细。
"""
from __future__ import annotations

import argparse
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


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", default=str(BASE / "dataset"))
    ap.add_argument("--out", default=str(BASE / "evaluation-report.json"))
    args = ap.parse_args()
    dataset = Path(args.dataset)
    manifest = json.loads((dataset / "manifest.json").read_text(encoding="utf-8"))
    rules = load_rules(REPO_ROOT / "shared" / "rules.json")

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
    report = {
        "generated_at": datetime.now(TZ8).isoformat(timespec="seconds"),
        "rules_version": rules.get("version", "v1.0.0"),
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
        "acceptance": {
            "malicious_detected_ge_16_of_18": tp >= 16,
            "false_positive_le_1_of_10": fp <= 1,
            "crashes_eq_0": crashes == 0,
        },
        "details": details,
    }
    out_path = Path(args.out)
    out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    print("=== PhishGuard 标准评测集结果 ===")
    print(f"样本: {report['samples']} | 恶意 {malicious_total} | 正常 {normal_total}")
    print(f"混淆矩阵: TP={tp} FN={fn} FP={fp} TN={tn}")
    print(f"检出率: {tp}/{malicious_total} = {report['detection_rate']} | 误报率: {fp}/{normal_total} = {report['false_positive_rate']} | 崩溃: {crashes}")
    print(f"耗时(ms): mean={report['timing_ms']['mean']} p50={report['timing_ms']['p50']} p95={report['timing_ms']['p95']} max={report['timing_ms']['max']}")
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
