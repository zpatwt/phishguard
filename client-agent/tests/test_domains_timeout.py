"""域名归一化（TR39 同形字折叠）、模板与硬超时子进程。"""
from __future__ import annotations

import json
from pathlib import Path

from phishguard.domains import decode_idna, levenshtein, norm_sld, parse_host
from phishguard.pipeline import scan_bytes
from phishguard.timeout import scan_isolated

REPO_ROOT = Path(__file__).resolve().parents[2]
DATASET = REPO_ROOT / "sandbox-eval" / "dataset"


def _sample(sample_id: str) -> Path:
    m = json.loads((DATASET / "manifest.json").read_text(encoding="utf-8"))
    for s in m["samples"]:
        if s["id"] == sample_id:
            return DATASET / s["file"]
    raise KeyError(sample_id)


def test_norm_sld_folds_cross_script_homoglyphs():
    assert decode_idna("xn--crp-finance-rnj") == "c\u043erp-finance"  # 西里尔 о
    assert norm_sld("xn--crp-finance-rnj") == norm_sld("corp-finance")
    assert norm_sld("c0rp-finance") == norm_sld("corp-finance")
    assert norm_sld("C0RP-FINANCE") == norm_sld("corp-finance")
    assert norm_sld("rnodern") == norm_sld("modern")
    assert levenshtein(norm_sld("corp-financ"), norm_sld("corp-finance")) == 1
    assert levenshtein(norm_sld("corp-finance"), norm_sld("corp-finance")) == 0


def test_parse_host_and_ip():
    h = parse_host("mail.corp-finance.com")
    assert h.registered == "corp-finance.com" and h.sld == "corp-finance" and h.suffix == "com"
    ip = parse_host("203.0.113.10")
    assert ip.is_ip and not ip.registered
    assert parse_host("xn--crp-finance-rnj.com").registered == "xn--crp-finance-rnj.com"


def test_scan_isolated_subprocess(rules_pkg):
    raw = _sample("M-15").read_bytes()
    out = scan_isolated(raw, timeout=10.0)
    assert out.state == "QUEUED"
    assert out.verdict.risk_score == 100 and out.verdict.risk_level == "HIGH"
    assert out.alert["verdict"]["evidences"][-1]["rule_id"] == "R-BAIT-001"


def test_scan_isolated_oversize_under_10s():
    raw = _sample("X-01").read_bytes()
    out = scan_isolated(raw, timeout=10.0)
    assert out.state == "SCANNED" and out.skipped_oversize == 1
