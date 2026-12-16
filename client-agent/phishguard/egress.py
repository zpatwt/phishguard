"""Egress Guard：出站前三层 Fail-Closed 安检。

L1 格式白名单（alert.schema.json）
L2 证据摘要模板（rules.json evidence_template）
L3 序列化后敏感内容黑名单兜底
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMA_PATH = REPO_ROOT / "shared" / "schemas" / "alert.schema.json"

EMAIL_RE = re.compile(r"\S+@\S+")
CN_RUN_RE = re.compile(r"[\u4e00-\u9fff]{30,}")
BASE64_RE = re.compile(r"[A-Za-z0-9+/=]{64,}")
QUERY_RE = re.compile(r"\?|token=")
PLACEHOLDER_RE = re.compile(r"\{[a-z_]+\}")
EXCLUDED_KEYS = {"sha256", "attachment_sha256", "idempotency_key"}
_SKIP_WALK_KEYS = {"sha256", "attachment_sha256", "idempotency_key"}


@dataclass
class EgressResult:
    allowed: bool
    stage: str | None = None  # L1 / L2 / L3
    reasons: list[str] = field(default_factory=list)


def _load_schema() -> dict:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def check_template(summary: str, template: str) -> bool:
    parts = re.split(PLACEHOLDER_RE, template)
    pattern = "^" + "(.*?)".join(re.escape(p) for p in parts) + "$"
    return re.match(pattern, summary, re.DOTALL) is not None


def _walk_strings(value, path=()):
    if isinstance(value, dict):
        for k, v in value.items():
            if k in _SKIP_WALK_KEYS:
                continue
            yield from _walk_strings(v, path + (k,))
    elif isinstance(value, list):
        for i, v in enumerate(value):
            yield from _walk_strings(v, path + (i,))
    elif isinstance(value, str):
        yield path, value


def guard(payload: dict, rules_pkg: dict) -> EgressResult:
    # ---------- L1：严格 Schema 白名单 ----------
    validator = Draft202012Validator(_load_schema(), format_checker=FormatChecker())
    l1 = [f"schema: {err.message}" for err in validator.iter_errors(payload)]
    if l1:
        return EgressResult(False, "L1", l1)

    # ---------- L2：证据摘要必须来自对应规则模板 ----------
    rules_by_id = {r["id"]: r for r in rules_pkg.get("rules", [])}
    l2: list[str] = []
    for ev in payload["verdict"]["evidences"]:
        rule = rules_by_id.get(ev.get("rule_id"))
        if not rule or not check_template(ev.get("summary", ""), rule.get("evidence_template", "")):
            l2.append(f"template: {ev.get('rule_id')} summary 不是规则模板渲染结果")
    if l2:
        return EgressResult(False, "L2", l2)

    # ---------- L3：序列化后黑名单兜底 ----------
    l3: list[str] = []
    serialized = json.dumps(payload, ensure_ascii=False, sort_keys=True)
    if EMAIL_RE.search(serialized):
        l3.append("blacklist: 明文邮箱")
    if CN_RUN_RE.search(serialized):
        l3.append("blacklist: 连续中文 >= 30")
    for _, text in _walk_strings(payload):
        if BASE64_RE.search(text):
            l3.append("blacklist: >=64 位 Base64 片段")
            break
    if QUERY_RE.search(serialized):
        l3.append("blacklist: URL 查询参数特征")
    if l3:
        return EgressResult(False, "L3", l3)
    return EgressResult(True, None, [])
