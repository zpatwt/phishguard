"""32 封标准评测集：预期规则、权重、底线、风险分与等级一致性。"""
from __future__ import annotations

import time
from pathlib import Path

import pytest

from phishguard.pipeline import scan_bytes

from test_rule_coverage import _blacklist_pkg



def test_dataset_counts(manifest):
    c = manifest["counts"]
    assert c["malicious"] == 20 and c["normal"] == 10 and c["malformed"] == 2 and c["total"] == 32

@pytest.mark.parametrize("category", ["malicious", "normal"])
def test_rules_scores_match_manifest(manifest, rules_pkg, category):
    samples = [s for s in manifest["samples"] if s["category"] == category]
    # 黑名单规则（R-BL-*）需带 blacklists 的规则包才能命中，评测期在内存注入
    pkg = _blacklist_pkg(rules_pkg, sha=True, sender=True)
    for s in samples:
        raw = (Path(__file__).resolve().parents[2] / "sandbox-eval" / "dataset" / s["file"]).read_bytes()
        t0 = time.perf_counter()
        out = scan_bytes(raw, pkg)
        elapsed = time.perf_counter() - t0
        assert elapsed < 10.0, f"{s['id']} 超时 {elapsed:.2f}s"
        exp = s["expected"]
        got_rules = out.verdict.rule_ids if out.verdict else None
        assert got_rules == exp["rules"], f"{s['id']} rules {got_rules} != {exp['rules']}"
        assert out.verdict.sum_weights == exp["sum_weights"], s["id"]
        assert out.verdict.override_floor == exp["override_floor"], s["id"]
        assert out.verdict.risk_score == exp["risk_score"], s["id"]
        assert out.verdict.risk_level == exp["risk_level"], s["id"]
        if category == "malicious":
            assert out.state in ("QUEUED", "BLOCKED") and out.alert is not None
            assert exp["risk_level"] in ("MEDIUM", "HIGH")
        else:
            assert exp["risk_level"] == "LOW"
            assert out.state == "SCANNED" and out.alert is None and out.counted


def test_malicious_egress_all_pass(manifest, rules_pkg):
    pkg = _blacklist_pkg(rules_pkg, sha=True, sender=True)
    for s in [x for x in manifest["samples"] if x["category"] == "malicious"]:
        raw = (Path(__file__).resolve().parents[2] / "sandbox-eval" / "dataset" / s["file"]).read_bytes()
        out = scan_bytes(raw, pkg)
        assert out.egress is not None and out.egress.allowed, f"{s['id']} 被安检误拦: {out.egress}"


def test_malformed_samples_do_not_crash(rules_pkg, sample_bytes):
    out_over = scan_bytes(sample_bytes("X-01"), rules_pkg)
    assert out_over.state == "SCANNED"
    assert out_over.skipped_oversize == 1
    assert out_over.verdict.rule_ids == []
    assert out_over.alert is None

    out_broken = scan_bytes(sample_bytes("X-02"), rules_pkg)
    assert out_broken.state == "FAILED"
    assert out_broken.fail_stage == "PARSE"
    assert out_broken.reason == "ZIP_CORRUPT"


def test_m15_alert_matches_schema_example_shape(rules_pkg, sample_bytes):
    out = scan_bytes(sample_bytes("M-15"), rules_pkg)
    assert out.state == "QUEUED"
    a = out.alert
    assert a["mail_meta"]["sender_domain"] == "c0rp-finance.xyz"
    assert a["mail_meta"]["subject_bait_tags"] == ["urgent_payment", "invoice_verify"]
    assert a["verdict"]["sum_weights"] == 145 and a["verdict"]["override_floor"] == 80
    assert a["verdict"]["risk_score"] == 100 and a["verdict"]["risk_level"] == "HIGH"
    assert [e["rule_id"] for e in a["verdict"]["evidences"]] == [
        "R-AUTH-001", "R-AUTH-002", "R-DOM-001", "R-URL-001", "R-ATT-002", "R-BAIT-001",
    ]
    assert "subject" not in str(a.keys()) and "body" not in str(a.keys())
