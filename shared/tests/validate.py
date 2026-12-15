#!/usr/bin/env python3
"""shared/ 契约自动校验（不依赖 pytest 即可运行）。

运行：python3 shared/tests/validate.py
"""
from __future__ import annotations

import copy
import json
import re
import sys
from pathlib import Path

try:
    import jsonschema
    from jsonschema import Draft202012Validator, FormatChecker
except Exception as exc:  # pragma: no cover
    raise SystemExit(f"需要安装 jsonschema 才能运行契约校验: {exc}")

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = ROOT / "schemas"
EXAMPLES = ROOT / "examples"

EXPECTED_RULE_IDS = [
    "R-AUTH-001", "R-AUTH-002", "R-AUTH-003", "R-AUTH-004", "R-AUTH-005",
    "R-DOM-001", "R-DOM-002", "R-DOM-003",
    "R-URL-001", "R-URL-002", "R-URL-003", "R-URL-004", "R-URL-005",
    "R-ATT-001", "R-ATT-002", "R-ATT-003", "R-ATT-004", "R-ATT-005",
    "R-BL-001", "R-BL-002", "R-BAIT-001",
]
DIMENSIONS = {
    "identity_auth",
    "lookalike_domain",
    "phishing_url",
    "attachment_magic",
    "blacklist_bait",
}
EMAIL_RE = re.compile(r"\S+@\S+")
CN_RUN_RE = re.compile(r"[\u4e00-\u9fff]{30,}")
BASE64_RE = re.compile(r"[A-Za-z0-9+/=]{64,}")
QUERY_RE = re.compile(r"\?|token=")
PLACEHOLDER_RE = re.compile(r"\{[a-z_]+\}")


def load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def validate_schema_defs():
    for name in ("alert.schema.json", "stats_daily.schema.json", "rules_package.schema.json"):
        schema = load_json(SCHEMAS / name)
        Draft202012Validator.check_schema(schema)


def validate_rules():
    rules_pkg = load_json(ROOT / "rules.json")
    pkg_schema = load_json(SCHEMAS / "rules_package.schema.json")
    validator = Draft202012Validator(pkg_schema, format_checker=FormatChecker())
    errors = sorted(validator.iter_errors(rules_pkg), key=lambda e: list(e.path))
    assert not errors, "rules.json 不符合 rules_package.schema.json: " + "; ".join(e.message for e in errors)

    rules = rules_pkg["rules"]
    ids = [r["id"] for r in rules]
    assert len(rules) == 21, f"规则数量应为 21，实际 {len(rules)}"
    assert len(set(ids)) == 21, "规则 id 存在重复"
    assert sorted(ids) == sorted(EXPECTED_RULE_IDS), "规则 id 集合与契约不一致"
    for rule in rules:
        assert rule["dimension"] in DIMENSIONS, rule["id"]
        assert isinstance(rule["weight"], int) and rule["weight"] >= 0
        assert rule["floor"] is None or (isinstance(rule["floor"], int) and 0 <= rule["floor"] <= 100)
        assert rule["evidence_template"], f"{rule['id']} 缺少证据模板"
        assert len(rule["evidence_template"]) <= 120, f"{rule['id']} 证据模板超过 120 字符"
        if rule["id"] in {"R-BL-001", "R-BL-002"}:
            assert rule["weight"] == 0 and rule["floor"] == 85
    return rules_pkg


def check_template(summary: str, template: str) -> bool:
    parts = [p for p in PLACEHOLDER_RE.split(template)]
    pattern = "^" + "(.*?)".join(re.escape(p) for p in parts) + "$"
    return re.match(pattern, summary, re.DOTALL) is not None


def walk_strings(value, path=()):
    if isinstance(value, dict):
        for k, v in value.items():
            if k in {"sha256", "attachment_sha256", "idempotency_key"}:
                continue
            yield from walk_strings(v, path + (k,))
    elif isinstance(value, list):
        for i, v in enumerate(value):
            yield from walk_strings(v, path + (i,))
    elif isinstance(value, str):
        yield path, value


def egress_guard(payload: dict, rules_by_id: dict) -> tuple[bool, list[str]]:
    """参考实现：三层校验。返回 (是否允许出站, 阻断原因列表)。"""
    reasons: list[str] = []
    validator = Draft202012Validator(load_json(SCHEMAS / "alert.schema.json"), format_checker=FormatChecker())
    for err in validator.iter_errors(payload):
        reasons.append(f"schema: {err.message}")
    if reasons:
        return False, reasons

    # 第二层：summary 必须来自对应规则模板
    for ev in payload["verdict"]["evidences"]:
        rule = rules_by_id.get(ev["rule_id"])
        if not rule or not check_template(ev["summary"], rule["evidence_template"]):
            reasons.append(f"template: {ev['rule_id']} summary 不是规则模板渲染结果")

    # 第三层：序列化后黑名单兜底
    serialized = json.dumps(payload, ensure_ascii=False, sort_keys=True)
    if EMAIL_RE.search(serialized):
        reasons.append("blacklist: 明文邮箱")
    if CN_RUN_RE.search(serialized):
        reasons.append("blacklist: 连续中文 >= 30")
    # 检查 Base64 时排除已声明 sha256 字段
    for path, text in walk_strings(payload):
        if BASE64_RE.search(text):
            reasons.append("blacklist: >=64 位 Base64 片段")
            break
    if QUERY_RE.search(serialized):
        reasons.append("blacklist: URL 查询参数特征")

    return len(reasons) == 0, reasons


def validate_alert_example(rules_pkg):
    rules_by_id = {r["id"]: r for r in rules_pkg["rules"]}
    alert = load_json(EXAMPLES / "alert.example.json")
    schema = load_json(SCHEMAS / "alert.schema.json")
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    errors = sorted(validator.iter_errors(alert), key=lambda e: list(e.path))
    assert not errors, "alert.example.json 不符合 alert.schema.json: " + "; ".join(e.message for e in errors)

    verdict = alert["verdict"]
    evs = verdict["evidences"]
    assert len(evs) == 6
    assert sum(ev["weight"] for ev in evs) == verdict["sum_weights"] == 145
    floors = [ev.get("override_floor", 0) for ev in evs]
    assert max(floors) == verdict["override_floor"] == 80
    assert min(100, max(verdict["sum_weights"], verdict["override_floor"])) == verdict["risk_score"] == 100
    assert verdict["risk_level"] == "HIGH"
    for ev in evs:
        rule = rules_by_id[ev["rule_id"]]
        assert ev["dimension"] == rule["dimension"], ev["rule_id"]
        assert ev["weight"] == rule["weight"], ev["rule_id"]
        if rule["floor"] is not None:
            assert ev.get("override_floor") == rule["floor"], ev["rule_id"]
        assert check_template(ev["summary"], rule["evidence_template"]), f"{ev['rule_id']} 模板不匹配"

    ok, reasons = egress_guard(alert, rules_by_id)
    assert ok, f"合法告警示例不应被拦截: {reasons}"

    # 6 类脏数据必须全部被拦截
    cases = {}

    dg01 = copy.deepcopy(alert)
    dg01["verdict"]["evidences"][0]["summary"] = "联系人 xiaowang@corp.com 的回复域不一致"
    cases["DG-01"] = dg01

    dg02 = copy.deepcopy(alert)
    dg02["verdict"]["evidences"][0]["summary"] = "这是一段超过三十个汉字的连续中文正文片段用来验证出站安检是否能够拦截它"
    cases["DG-02"] = dg02

    dg03 = copy.deepcopy(alert)
    dg03["verdict"]["evidences"][0]["summary"] = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ejAxMjM0NTY3ODk="
    cases["DG-03"] = dg03

    dg04 = copy.deepcopy(alert)
    dg04["indicators"]["suspicious_url_domains"] = ["verify-pay-portal.top?token=abc123"]
    cases["DG-04"] = dg04

    dg05 = copy.deepcopy(alert)
    dg05["raw_body"] = "secret mail body"
    cases["DG-05"] = dg05

    dg06 = copy.deepcopy(alert)
    dg06["verdict"]["evidences"][0]["summary"] = "超长摘要" * 40
    cases["DG-06"] = dg06

    for case_id, payload in cases.items():
        ok, reasons = egress_guard(payload, rules_by_id)
        assert not ok, f"{case_id} 未被 Egress Guard 拦截"
        assert reasons, f"{case_id} 应记录阻断原因"
    return alert


def validate_stats_example():
    stats = load_json(EXAMPLES / "stats_daily.example.json")
    schema = load_json(SCHEMAS / "stats_daily.schema.json")
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    errors = sorted(validator.iter_errors(stats), key=lambda e: list(e.path))
    assert not errors, "stats_daily.example.json 不符合 Schema: " + "; ".join(e.message for e in errors)
    assert stats["scanned_total"] == stats["low"] + stats["medium"] + stats["high"]


def run_all():
    validate_schema_defs()
    rules_pkg = validate_rules()
    validate_alert_example(rules_pkg)
    validate_stats_example()
    # 双库 DDL 与 OpenAPI 结构校验（独立脚本，按文件路径加载）
    import importlib.util
    for name in ("validate_ddl.py", "validate_openapi.py"):
        spec = importlib.util.spec_from_file_location(name.replace(".py", ""), Path(__file__).with_name(name))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        mod.run_all()
    return True


if __name__ == "__main__":
    run_all()
    print("shared/ 契约校验全部通过：3 个 Schema、21 条规则、告警/统计示例、6 类脏数据门禁")
