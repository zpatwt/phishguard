"""Egress Guard 三层安检：DG-01~06 6/6 阻断，合法示例放行。"""
from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from phishguard.egress import guard

REPO_ROOT = Path(__file__).resolve().parents[2]
EXAMPLE = json.loads((REPO_ROOT / "shared" / "examples" / "alert.example.json").read_text(encoding="utf-8"))


def test_valid_example_passes(rules_pkg):
    res = guard(copy.deepcopy(EXAMPLE), rules_pkg)
    assert res.allowed and res.stage is None


def _cases():
    cases = {}
    dg01 = copy.deepcopy(EXAMPLE)
    dg01["verdict"]["evidences"][0]["summary"] = "联系人 xiaowang@corp.com 的回复域不一致"
    cases["DG-01"] = (dg01, {"L2", "L3"})

    dg02 = copy.deepcopy(EXAMPLE)
    dg02["verdict"]["evidences"][0]["summary"] = "这是一段超过三十个汉字的连续中文正文片段用来验证出站安检是否能够拦截它"
    cases["DG-02"] = (dg02, {"L2", "L3"})

    dg03 = copy.deepcopy(EXAMPLE)
    dg03["verdict"]["evidences"][0]["summary"] = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5ejAxMjM0NTY3ODk="
    cases["DG-03"] = (dg03, {"L2", "L3"})

    dg04 = copy.deepcopy(EXAMPLE)
    dg04["indicators"]["suspicious_url_domains"] = ["verify-pay-portal.top?token=abc123"]
    cases["DG-04"] = (dg04, {"L1", "L3"})

    dg05 = copy.deepcopy(EXAMPLE)
    dg05["raw_body"] = "secret mail body"
    cases["DG-05"] = (dg05, {"L1"})

    dg06 = copy.deepcopy(EXAMPLE)
    dg06["verdict"]["evidences"][0]["summary"] = "超长摘要" * 40
    cases["DG-06"] = (dg06, {"L1"})
    return cases


@pytest.mark.parametrize("case_id", ["DG-01", "DG-02", "DG-03", "DG-04", "DG-05", "DG-06"])
def test_dirty_data_blocked(case_id, rules_pkg):
    payload, expected_stages = _cases()[case_id]
    res = guard(payload, rules_pkg)
    assert not res.allowed, f"{case_id} 未被拦截"
    assert res.stage in expected_stages, (case_id, res.stage, res.reasons)
    assert res.reasons


def test_l2_template_mismatch_blocks(rules_pkg):
    p = copy.deepcopy(EXAMPLE)
    p["verdict"]["evidences"][0]["summary"] = "随意编造的一句话摘要"
    res = guard(p, rules_pkg)
    assert not res.allowed and res.stage == "L2"


def test_l1_extra_field_and_wrong_domain_block(rules_pkg):
    p = copy.deepcopy(EXAMPLE)
    p["mail_meta"]["extra"] = 1
    assert guard(p, rules_pkg).stage == "L1"
    p2 = copy.deepcopy(EXAMPLE)
    p2["mail_meta"]["sender_domain"] = "UPPER-CASE.TOP"
    assert guard(p2, rules_pkg).stage == "L1"
