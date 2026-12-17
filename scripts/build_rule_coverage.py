#!/usr/bin/env python3
"""由「规则包 + 覆盖测试 + 评测报告」自动生成 `docs/规则覆盖矩阵.md`（AC-B4）。

数据来源（全部是机器可读的产物，不手填）：
  1. `shared/rules.json`                        → 规则ID / 维度 / 权重 / floor
  2. `client-agent/tests/test_rule_coverage.py` → 正例测试 / 反例测试（pytest 节点 ID）
     取证方式：`pytest --collect-only -q` 拿到按规则 id 参数化的用例名
  3. `sandbox-eval/evaluation-report.json`      → 评测样本（哪些样本命中了该规则）

用法：
    python3 scripts/build_rule_coverage.py                 # 生成 docs/规则覆盖矩阵.md
    python3 scripts/build_rule_coverage.py --check         # 只校验，不写文件（CI 可用）
    python3 scripts/build_rule_coverage.py --out <路径>
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
RULES_PATH = REPO_ROOT / "shared" / "rules.json"
COVERAGE_TEST = REPO_ROOT / "client-agent" / "tests" / "test_rule_coverage.py"
REPORT_PATH = REPO_ROOT / "sandbox-eval" / "evaluation-report.json"
DEFAULT_OUT = REPO_ROOT / "docs" / "规则覆盖矩阵.md"

TZ8 = timezone(timedelta(hours=8))

# 正例 / 反例样本的取值从覆盖测试文件里读（`_load_sample_maps`），不手填
POSITIVE_SAMPLE: dict[str, str] = {}
COUNTER_SAMPLE: dict[str, str] = {}

DIM_LABEL = {
    "identity_auth": "身份与认证对齐",
    "lookalike_domain": "形近仿冒域名",
    "phishing_url": "链接与 HTML 欺骗",
    "attachment_magic": "附件魔数家族",
    "blacklist_bait": "黑名单与" + "诱饵内容",
}

DIM_ORDER = list(DIM_LABEL)




def _load_sample_maps() -> None:
    """从覆盖测试模块里取 POSITIVE_SAMPLE / COUNTER_EXAMPLE_SAMPLE 两组字面量。"""
    import importlib.util

    spec = importlib.util.spec_from_file_location("_coverage_map", COVERAGE_TEST)
    if spec is None or spec.loader is None:
        raise SystemExit(f"读不到覆盖测试: {COVERAGE_TEST}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    POSITIVE_SAMPLE.update(getattr(mod, "POSITIVE_SAMPLE", {}))
    COUNTER_SAMPLE.update(getattr(mod, "COUNTER_EXAMPLE_SAMPLE", {}))


def load_rules() -> dict:
    return json.loads(RULES_PATH.read_text(encoding="utf-8"))


def load_report() -> dict:
    if not REPORT_PATH.exists():
        raise SystemExit(
            f"找不到评测报告: {REPORT_PATH}\n"
            "请先运行: python3 sandbox-eval/generate_dataset.py && python3 sandbox-eval/run_evaluation.py"
        )
    return json.loads(REPORT_PATH.read_text(encoding="utf-8"))


def collect_test_ids() -> list[str]:
    """用 pytest --collect-only 拿到覆盖测试的节点 ID（不执行测试，快）。"""
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q",
         "tests/test_rule_coverage.py::test_rule_positive",
         "tests/test_rule_coverage.py::test_rule_negative"],
        cwd=str(REPO_ROOT / "client-agent"),
        capture_output=True, text=True,
    )
    ids = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line.startswith("tests/"):
            ids.append(line)
    if not ids:
        raise SystemExit("收集覆盖测试失败：\n" + proc.stdout[-2000:] + proc.stderr[-2000:])
    return ids


def build_matrix(rules_pkg: dict, report: dict, node_ids: list[str]) -> list[dict]:
    positive: dict[str, str] = {}
    negative: dict[str, str] = {}
    for nid in node_ids:
        m = re.match(r".*::(test_rule_\w+)\[([^\]]+)\]", nid)
        if not m:
            continue
        kind, rule_id = m.group(1), m.group(2)
        if kind == "test_rule_positive":
            positive[rule_id] = nid.split("::")[-1]
        elif kind == "test_rule_negative":
            negative[rule_id] = nid.split("::")[-1]

    samples_by_rule: dict[str, list[str]] = {}
    for d in report.get("details", []):
        for rid in d.get("got_rules") or []:
            samples_by_rule.setdefault(rid, []).append(d["id"])

    rows = []
    for rule in rules_pkg["rules"]:
        rid = rule["id"]
        rows.append({
            "id": rid,
            "dimension": rule["dimension"],
            "weight": rule["weight"],
            "floor": rule.get("floor"),
            "positive": positive.get(rid, ""),
            "negative": negative.get(rid, ""),
            "samples": sorted(set(samples_by_rule.get(rid, []))),
            "positive_sample": POSITIVE_SAMPLE.get(rid, ""),
            "negative_sample": COUNTER_SAMPLE.get(rid, ""),
        })
    rows.sort(key=lambda r: (DIM_ORDER.index(r["dimension"]) if r["dimension"] in DIM_ORDER else 99, r["id"]))
    return rows


def render(rows: list[dict], rules_pkg: dict, report: dict) -> str:
    cov = report.get("coverage") or {}
    generated = datetime.now(TZ8).isoformat(timespec="seconds")
    lines: list[str] = []
    lines.append("# 规则覆盖矩阵（自动生成，勿手改）")
    lines.append("")
    lines.append(f"> 生成时间：{generated}  ")
    lines.append("> 生成脚本：`scripts/build_rule_coverage.py`  ")
    lines.append("> 数据来源：`shared/rules.json` · `client-agent/tests/test_rule_coverage.py` · "
                 "`sandbox-eval/evaluation-report.json`")
    lines.append("")
    lines.append("覆盖口径：**L2** —— 每条规则至少 1 个正例（实测命中）+ 1 个反例（实测不命中，"
                 "反例优先用评测集内的跨规则负样本，并用自建干净样本再校验一次）。")
    lines.append("")
    lines.append("## 覆盖总览")
    lines.append("")
    lines.append(f"- 规则总数：**{cov.get('total', len(rules_pkg['rules']))}** 条（规则包 `{rules_pkg.get('version')}`）")
    lines.append(f"- 评测集命中：**{cov.get('triggered', 0)}/{cov.get('total', len(rules_pkg['rules']))}**")
    missing = cov.get("missing") or []
    lines.append(f"- 未覆盖规则：{'无' if not missing else '、'.join(missing)}")
    lines.append(f"- 覆盖测试用例：{sum(1 for r in rows if r['positive'])} 个正例 + "
                 f"{sum(1 for r in rows if r['negative'])} 个反例")
    lines.append(f"- 评测报告：`{REPORT_PATH.relative_to(REPO_ROOT)}`（generated_at "
                 f"{report.get('generated_at')}，样本 {report.get('samples')} 封）")
    lines.append("")
    lines.append("## 21 条规则覆盖矩阵")
    lines.append("")
    lines.append("| 规则ID | 维度 | 权重 | floor | 正例 | 反例 | 评测样本 |")
    lines.append("| --- | --- | --- | --- | --- | --- | --- |")
    for r in rows:
        dim = f"{DIM_LABEL.get(r['dimension'], r['dimension'])}（`{r['dimension']}`）"
        floor = "—" if r["floor"] is None else str(r["floor"])
        pos = f"`{r['positive']}`" if r["positive"] else "**缺**"
        neg = f"`{r['negative']}`" if r["negative"] else "**缺**"
        samples = "、".join(r["samples"]) if r["samples"] else "**未命中**"
        lines.append(f"| `{r['id']}` | {dim} | {r['weight']} | {floor} | {pos} | {neg} | {samples} |")
    lines.append("")
    lines.append("## 维度分布")
    lines.append("")
    lines.append("| 维度 | 规则数 | 规则 |")
    lines.append("| --- | --- | --- |")
    for dim in DIM_ORDER:
        ids = [r["id"] for r in rows if r["dimension"] == dim]
        lines.append(f"| {DIM_LABEL[dim]}（`{dim}`） | {len(ids)} | {'、'.join(f'`{i}`' for i in ids)} |")
    lines.append("")
    lines.append("## 正反例取证（来自实测结果）")
    lines.append("")
    lines.append("| 规则ID | 正例样本（命中） | 反例样本（不命中） |")
    lines.append("| --- | --- | --- |")
    for r in rows:
        lines.append(f"| `{r['id']}` | {r['positive_sample']} | {r['negative_sample']} |")
    lines.append("")
    lines.append("## 说明")
    lines.append("")
    lines.append("- 「正例 / 反例」列是 pytest 节点 ID（`test_rule_positive[R-XXX-000]` / "
                 "`test_rule_negative[R-XXX-000]`），由 `client-agent/tests/test_rule_coverage.py` "
                 "按规则 id 参数化；`--collect-only` 取证，不代表执行结果。")
    lines.append("- R-BL-001 / R-BL-002 需要带黑名单的规则包才能触发：评测与测试都在**内存里**"
                 "注入评测专用黑名单，`shared/rules.json` 的默认 `blacklists` 保持空表。")
    lines.append("- 「评测样本」列取 `evaluation-report.json` 中 `got_rules` 命中该规则的样本 ID。")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="生成 docs/规则覆盖矩阵.md")
    ap.add_argument("--out", default=str(DEFAULT_OUT), help="输出路径（缺省 docs/规则覆盖矩阵.md）")
    ap.add_argument("--check", action="store_true", help="只校验覆盖是否 21/21，不写文件")
    args = ap.parse_args()

    rules_pkg = load_rules()
    report = load_report()
    _load_sample_maps()
    node_ids = collect_test_ids()
    rows = build_matrix(rules_pkg, report, node_ids)

    missing_positive = [r["id"] for r in rows if not r["positive"]]
    missing_negative = [r["id"] for r in rows if not r["negative"]]
    missing_samples = [r["id"] for r in rows if not r["samples"]]

    if args.check:
        ok = not (missing_positive or missing_negative or missing_samples)
        print(f"规则数: {len(rows)}")
        print(f"缺正例: {missing_positive or '无'}")
        print(f"缺反例: {missing_negative or '无'}")
        print(f"评测未命中: {missing_samples or '无'}")
        print("覆盖校验:", "通过（21/21 规则各 ≥1 正例 + ≥1 反例，且评测集全部命中）" if ok else "未通过")
        return 0 if ok else 1

    text = render(rows, rules_pkg, report)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8")
    print(f"已生成 {out}（{len(rows)} 条规则）")
    print(f"  缺正例: {missing_positive or '无'}")
    print(f"  缺反例: {missing_negative or '无'}")
    print(f"  评测未命中: {missing_samples or '无'}")
    return 0 if not (missing_positive or missing_negative or missing_samples) else 1


if __name__ == "__main__":
    raise SystemExit(main())
