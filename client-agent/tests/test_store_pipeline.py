"""本地 SQLite 队列、定位号反查、去重与隐私红线。"""
from __future__ import annotations

import json
import os
import stat
from pathlib import Path

from phishguard.pipeline import scan_bytes
from phishguard.rules_engine import load_rules
from phishguard.store import LocalStore

REPO_ROOT = Path(__file__).resolve().parents[2]
DATASET = REPO_ROOT / "sandbox-eval" / "dataset"


def _sample(sample_id: str) -> Path:
    m = json.loads((DATASET / "manifest.json").read_text(encoding="utf-8"))
    for s in m["samples"]:
        if s["id"] == sample_id:
            return DATASET / s["file"]
    raise KeyError(sample_id)


def test_import_high_queued_and_lookup(tmp_path):
    db = tmp_path / "client.sqlite3"
    store = LocalStore(db)
    try:
        res = store.process_file(_sample("M-15"))
        assert res["state"] == "QUEUED"
        assert res["risk_level"] == "HIGH" and res["risk_score"] == 100
        assert res["local_case_id"].startswith("PG-")
        assert len(res["rules"]) == 6
        # 重复导入按内容哈希去重
        dup = store.process_file(_sample("M-15"))
        assert dup["duplicate"] is True and dup["local_case_id"] == res["local_case_id"]
        # 待报载荷符合 alert schema 并能通过 Egress Guard
        queued = store.list_queued()
        assert len(queued) == 1
        assert queued[0]["payload"]["verdict"]["risk_level"] == "HIGH"
        # 本机反查
        row = store.lookup(res["local_case_id"])
        assert row is not None
        assert row["state"] == "QUEUED"
        assert row["risk_score"] == 100
        assert json.loads(row["evidences_json"])[0]["rule_id"] == "R-AUTH-001"
        # 权限 0600
        if os.name == "posix":
            assert stat.S_IMODE(db.stat().st_mode) == 0o600
    finally:
        store.close()


def test_low_mail_counted_locally_without_alert(tmp_path):
    db = tmp_path / "client.sqlite3"
    store = LocalStore(db)
    try:
        res = store.process_file(_sample("N-09"))
        assert res["state"] == "SCANNED" and res["risk_level"] == "LOW" and res["risk_score"] == 10
        assert store.list_queued() == []
        counts = store.daily_counts()
        assert counts is not None
        assert counts["scanned_total"] == 1 and counts["low"] == 1 and counts["medium"] == 0 and counts["high"] == 0
        # 查询不到邮箱原文、主题原文与真实明文邮箱
        raw = db.read_bytes()
        for forbidden in [b"12\xe6\x9c\x88\xe5\xb7\xa5\xe8\xb5\x84\xe6\x9d\xa1", b"hr@corp-finance.com", b"employee@corp-finance.com"]:
            assert forbidden not in raw, f"本地库出现禁止存储内容: {forbidden!r}"
    finally:
        store.close()


def test_medium_high_counted_in_daily_stats(tmp_path):
    db = tmp_path / "client.sqlite3"
    store = LocalStore(db)
    try:
        m01 = store.process_file(_sample("M-01"))
        m15 = store.process_file(_sample("M-15"))
        n01 = store.process_file(_sample("N-01"))
        assert m01["state"] == "QUEUED" and m01["risk_level"] == "MEDIUM"
        assert m15["state"] == "QUEUED" and m15["risk_level"] == "HIGH"
        assert n01["state"] == "SCANNED" and n01["risk_level"] == "LOW"
        counts = store.daily_counts()
        assert counts is not None
        assert counts["scanned_total"] == 3
        assert counts["low"] == 1 and counts["medium"] == 1 and counts["high"] == 1
    finally:
        store.close()


def test_malformed_mark_failed(tmp_path):
    db = tmp_path / "client.sqlite3"
    store = LocalStore(db)
    try:
        res = store.process_file(_sample("X-02"))
        assert res["state"] == "FAILED" and res["fail_stage"] == "PARSE"
        assert store.lookup(res["local_case_id"]) is None
    finally:
        store.close()


def test_no_sensitive_raw_fields_in_alert(rules_pkg, sample_bytes):
    for sid in ["M-01", "M-04", "M-09", "M-15", "M-18"]:
        out = scan_bytes(sample_bytes(sid), rules_pkg)
        assert out.alert is not None
        s = json.dumps(out.alert, ensure_ascii=False)
        assert "employee@corp-finance.com" not in s
        assert "@" not in s.replace("token=", "")
        assert ".pdf.exe" not in s and "invoice.pdf" not in s


def test_rule_cache_takes_precedence_over_bundled_rules(tmp_path):
    """sync-rules 写入 rule_cache 后，后续 import 的判分要用缓存的规则包（版本号随包走）。"""
    from phishguard.rules_engine import load_rules as _load
    from phishguard.store import read_cached_rules

    db = tmp_path / "cached.sqlite3"
    store = LocalStore(db)
    try:
        pkg = _load()
        pkg = dict(pkg)
        pkg["version"] = "v9.9.9"
        store.conn.execute(
            "INSERT INTO rule_cache (id, version, sha256, etag, payload_json, updated_at)"
            " VALUES (1, ?, ?, ?, ?, datetime('now'))",
            ("v9.9.9", "a" * 64, '"v9.9.9"', json.dumps(pkg, ensure_ascii=False)),
        )
        store.conn.commit()
        assert (read_cached_rules(db) or {}).get("version") == "v9.9.9"
        res = store.process_file(_sample("M-15"))
        row = store.conn.execute(
            "SELECT queued_payload FROM mail_queue WHERE local_case_id=?", (res["local_case_id"],)
        ).fetchone()
        payload = json.loads(row["queued_payload"])
        assert payload["rule_bundle_version"] == "v9.9.9"
    finally:
        store.close()
    assert read_cached_rules(tmp_path / "no-such.sqlite3") is None
