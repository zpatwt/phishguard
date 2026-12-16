"""客户端 Agent ↔ 服务端 端到端联调。

真实调用客户端解析/规则/Egress Guard 生成脱敏告警 → 上报服务端 → 管理员处置/拉黑
→ 规则版本递增 → 客户端用新规则包复测新邮件（命中 R-BL-002）。
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from conftest import issue_token, login, submit_alert

REPO_ROOT = Path(__file__).resolve().parents[2]
DATASET = REPO_ROOT / "sandbox-eval" / "dataset"


def _sample_path(sample_id: str) -> Path | None:
    manifest = DATASET / "manifest.json"
    if not manifest.exists():
        return None
    for s in json.loads(manifest.read_text(encoding="utf-8"))["samples"]:
        if s["id"] == sample_id:
            p = DATASET / s["file"]
            return p if p.exists() else None
    return None


def test_client_agent_to_server_and_rule_hot_update(client):
    m15 = _sample_path("M-15")
    m04 = _sample_path("M-04")
    if m15 is None or m04 is None:
        pytest.skip("评测集 .eml 未生成（运行 python3 sandbox-eval/generate_dataset.py）")

    from phishguard.pipeline import scan_bytes
    from phishguard.rules_engine import load_rules

    h_admin = login(client, "admin")
    h_alice = login(client, "alice")
    tok = issue_token(client, h_alice, label="工位电脑")
    rules_pkg = load_rules(REPO_ROOT / "shared" / "rules.json")

    out = scan_bytes(m15.read_bytes(), rules_pkg, client_id=tok["client_id"], ingest_source="eml_import")
    assert out.state == "QUEUED" and out.egress.allowed
    r = submit_alert(client, tok["token"], out.alert)
    assert r.status_code == 201, r.text
    alert_id = r.json()["id"]
    # 幂等重复上报
    r2 = submit_alert(client, tok["token"], out.alert)
    assert r2.status_code == 200 and r2.json()["deduplicated"] is True and r2.json()["id"] == alert_id

    detail = client.get(f"/api/v1/alerts/{alert_id}", headers=h_alice).json()
    assert detail["verdict"]["risk_level"] == "HIGH" and detail["verdict"]["risk_score"] == 100
    assert [e["rule_id"] for e in detail["verdict"]["evidences"]] == [
        "R-AUTH-001", "R-AUTH-002", "R-DOM-001", "R-URL-001", "R-ATT-002", "R-BAIT-001",
    ]

    # 管理员一键拉黑 → 规则版本 v1.0.1，黑名单含发件域与附件 SHA256
    r = client.patch(f"/api/v1/alerts/{alert_id}/verdict", json={"action": "blocklist"}, headers=h_admin)
    assert r.status_code == 200 and r.json()["published_rule_version"] == "v1.0.1"

    # 客户端条件拉取新规则包并校验摘要
    latest = client.get("/api/v1/rules/latest", headers={"X-Agent-Token": tok["token"]})
    assert latest.status_code == 200 and latest.json()["version"] == "v1.0.1"
    new_pkg = latest.json()
    assert "c0rp-finance.xyz" in new_pkg["blacklists"]["sender_domains"]
    from phishguard.egress import check_template  # noqa: F401  (模块可导入)
    from app.rules_utils import canonical_rules_sha256

    assert new_pkg["sha256"] == canonical_rules_sha256(new_pkg["rules"], new_pkg["blacklists"])

    # 新邮件（同发件域，原低分样本 M-04）用新规则包复测：命中 R-BL-002 底线 85 → HIGH
    out2 = scan_bytes(m04.read_bytes(), new_pkg, client_id=tok["client_id"], ingest_source="eml_import")
    assert "R-BL-002" in out2.verdict.rule_ids
    assert out2.verdict.override_floor == 85 and out2.verdict.risk_level == "HIGH"
    assert out2.state == "QUEUED"
    r3 = submit_alert(client, tok["token"], out2.alert)
    assert r3.status_code == 201
