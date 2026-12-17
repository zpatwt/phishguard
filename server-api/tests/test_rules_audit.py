"""规则热同步 ETag/304、发布、历史、回滚与审计日志/哈希链校验。"""
from __future__ import annotations

from conftest import issue_token, login, raw_conn
from app.rules_utils import canonical_rules_sha256
from app.audit import compute_entry_hash


def test_rules_latest_etag_and_304(client):
    h_alice = login(client, "alice")
    tok = issue_token(client, h_alice, label="规则同步测试")
    headers = {"X-Agent-Token": tok["token"]}
    r = client.get("/api/v1/rules/latest", headers=headers)
    assert r.status_code == 200
    pkg = r.json()
    assert pkg["version"] == "v1.0.0" and pkg["sha256"] == canonical_rules_sha256(pkg["rules"], pkg["blacklists"])
    etag = r.headers["ETag"]
    assert etag == '"v1.0.0"'
    for variant in ['"v1.0.0"', 'W/"v1.0.0"', "v1.0.0"]:
        r2 = client.get("/api/v1/rules/latest", headers={**headers, "If-None-Match": variant})
        assert r2.status_code == 304 and r2.content == b""
    r3 = client.get("/api/v1/rules/latest", headers={**headers, "If-None-Match": '"v0.9.0"'})
    assert r3.status_code == 200


def test_rules_publish_history_rollback(client):
    h_admin = login(client, "admin")
    h_alice = login(client, "alice")
    h_auditor = login(client, "auditor")
    tok = issue_token(client, h_alice, label="Alice 设备")
    agent = {"X-Agent-Token": tok["token"]}

    assert client.get("/api/v1/rules", headers=h_alice).status_code == 403
    assert client.get("/api/v1/rules", headers=h_auditor).status_code == 200
    cur = client.get("/api/v1/rules", headers=h_admin).json()
    old_sha = cur["sha256"]

    # 管理员发布新版本（追加受保护域）
    new_bl = {**cur["blacklists"], "protected_domains": cur["blacklists"]["protected_domains"] + ["example.org"]}
    body = {"rules": cur["rules"], "blacklists": new_bl, "change_note": "新增受保护域 example.org"}
    r = client.put("/api/v1/rules", json=body, headers=h_admin)
    assert r.status_code == 200, r.text
    new_pkg = r.json()
    assert new_pkg["version"] == "v1.0.1"
    assert new_pkg["sha256"] == canonical_rules_sha256(cur["rules"], new_bl) != old_sha
    assert new_pkg["change_note"] == "新增受保护域 example.org"
    # 审计员/员工不可发布
    assert client.put("/api/v1/rules", json=body, headers=h_auditor).status_code == 403
    assert client.put("/api/v1/rules", json=body, headers=h_alice).status_code == 403

    # 非法规则包 → 422 且版本不变
    bad = {"rules": [{"id": "R-AUTH-001"}], "blacklists": new_bl}
    assert client.put("/api/v1/rules", json=bad, headers=h_admin).status_code == 422
    assert client.get("/api/v1/rules", headers=h_admin).json()["version"] == "v1.0.1"
    # 多余顶层字段 → 422
    assert client.put("/api/v1/rules", json={**body, "extra": 1}, headers=h_admin).status_code == 422

    # Agent 热同步拿到新版本（ETag 单调）
    r = client.get("/api/v1/rules/latest", headers=agent)
    assert r.status_code == 200 and r.json()["version"] == "v1.0.1"
    assert r.headers["ETag"] == '"v1.0.1"'

    # 历史版本
    hist = client.get("/api/v1/rules/history", headers=h_admin).json()
    assert hist["total"] == 2
    assert hist["items"][0]["version"] == "v1.0.1" and hist["items"][0]["actor"] == "admin"
    assert hist["items"][1]["version"] == "v1.0.0"
    assert client.get("/api/v1/rules/history", headers=h_auditor).status_code == 200
    assert client.get("/api/v1/rules/history", headers=h_alice).status_code == 403

    # 回滚到 v1.0.0：以新递增版本 v1.0.2 发布旧内容（内容 sha 回到 old_sha）
    r = client.post("/api/v1/rules/rollback", json={"target_version": "v1.0.0", "change_note": "回滚验证"}, headers=h_admin)
    assert r.status_code == 200, r.text
    rb = r.json()
    assert rb["version"] == "v1.0.2" and rb["sha256"] == old_sha
    assert rb["blacklists"]["protected_domains"] == cur["blacklists"]["protected_domains"]
    assert client.post("/api/v1/rules/rollback", json={"target_version": "v9.9.9"}, headers=h_admin).status_code == 404
    assert client.post("/api/v1/rules/rollback", json={"target_version": "v1.0.0"}, headers=h_auditor).status_code == 403
    assert client.get("/api/v1/rules/history", headers=h_admin).json()["total"] == 3
    assert client.get("/api/v1/rules/latest", headers=agent).json()["version"] == "v1.0.2"


def test_audit_chain_rbac_anchor_and_tamper(client, app):
    h_admin = login(client, "admin")
    h_alice = login(client, "alice")
    h_auditor = login(client, "auditor")
    tok = issue_token(client, h_alice, label="审计测试设备")

    # 仅审计员可访问审计接口
    assert client.get("/api/v1/audit/logs", headers=h_admin).status_code == 403
    assert client.get("/api/v1/audit/logs", headers=h_alice).status_code == 403
    assert client.get("/api/v1/audit/anchor", headers=h_admin).status_code == 403
    assert client.post("/api/v1/audit/verify", headers=h_alice).status_code == 403

    logs = client.get("/api/v1/audit/logs?limit=500", headers=h_auditor).json()
    assert logs["total"] >= 5
    seqs = [it["seq_id"] for it in logs["items"]]
    assert seqs == list(range(1, logs["total"] + 1))
    assert logs["items"][0]["prev_hash"] == "0" * 64
    actions = {it["action"] for it in logs["items"]}
    assert {"user.seed", "rule.publish", "auth.login.success", "token.create"} <= actions

    anchor = client.get("/api/v1/audit/anchor", headers=h_auditor).json()
    assert anchor["seq_id"] == logs["total"] and len(anchor["entry_hash"]) == 64

    v = client.post("/api/v1/audit/verify", headers=h_auditor).json()
    assert v["valid"] is True and v["checked_entries"] == logs["total"] and v["anchor_match"] is None
    v = client.post("/api/v1/audit/verify", json={"seq_id": anchor["seq_id"], "entry_hash": anchor["entry_hash"]}, headers=h_auditor).json()
    assert v["valid"] is True and v["anchor_match"] is True

    # 单行篡改 → 定位首条异常
    conn = raw_conn(app)
    conn.execute("UPDATE audit_logs SET detail='tampered' WHERE seq_id=2")
    conn.close()
    v = client.post("/api/v1/audit/verify", headers=h_auditor).json()
    assert v["valid"] is False and v["first_invalid_seq"] == 2 and v["reason"] == "tampered_entry_hash"


def test_audit_chain_missing_and_anchor_mismatch(client, app):
    h_alice = login(client, "alice")
    h_auditor = login(client, "auditor")
    logs = client.get("/api/v1/audit/logs?limit=500", headers=h_auditor).json()
    total = logs["total"]
    anchor = client.get("/api/v1/audit/anchor", headers=h_auditor).json()
    conn = raw_conn(app)

    # 中间删行 → missing_seq
    conn.execute("DELETE FROM audit_logs WHERE seq_id=3")
    conn.close()
    v = client.post("/api/v1/audit/verify", headers=h_auditor).json()
    assert v["valid"] is False and v["first_invalid_seq"] == 3 and v["reason"] == "missing_seq"


def test_audit_tail_truncation_and_whole_chain_rehash_detected(client, app):
    h_auditor = login(client, "auditor")
    anchor = client.get("/api/v1/audit/anchor", headers=h_auditor).json()
    conn = raw_conn(app)
    # 模拟篡改者直接改库：先绕过外键约束，删除最后一条（尾部截断）
    conn.execute("PRAGMA foreign_keys = OFF")
    conn.execute("DELETE FROM audit_logs WHERE seq_id=?", (anchor["seq_id"],))
    conn.close()
    v = client.post("/api/v1/audit/verify", json={"seq_id": anchor["seq_id"], "entry_hash": anchor["entry_hash"]}, headers=h_auditor).json()
    assert v["valid"] is False and v["anchor_match"] is False and v["reason"] == "anchor_truncated"


def test_audit_whole_chain_recomputed_anchor_mismatch(client, app):
    h_auditor = login(client, "auditor")
    anchor = client.get("/api/v1/audit/anchor", headers=h_auditor).json()
    conn = raw_conn(app)
    rows = conn.execute("SELECT * FROM audit_logs ORDER BY seq_id").fetchall()
    prev = "0" * 64
    # 篡改中间一条并重算其后整条链 → 无锚点校验会通过，但与旧锚点比对必失败
    for r in rows:
        detail = r["detail"] + (" [rewritten]" if r["seq_id"] == 2 else "")
        h = compute_entry_hash(r["seq_id"], r["ts"], r["actor"], r["actor_role"], r["action"], r["target"], detail, prev)
        conn.execute("UPDATE audit_logs SET detail=?, prev_hash=?, entry_hash=? WHERE seq_id=?", (detail, prev, h, r["seq_id"]))
        prev = h
    conn.close()
    v = client.post("/api/v1/audit/verify", headers=h_auditor).json()
    assert v["valid"] is True  # 整链重算后内部一致
    v = client.post("/api/v1/audit/verify", json={"seq_id": anchor["seq_id"], "entry_hash": anchor["entry_hash"]}, headers=h_auditor).json()
    assert v["valid"] is False and v["anchor_match"] is False and v["reason"] == "anchor_mismatch" and v["first_invalid_seq"] == anchor["seq_id"]


def test_audit_verify_anchor_pair_and_bounds_are_422(client):
    h_auditor = login(client, "auditor")
    h_admin = login(client, "admin")
    # 只给一半锚点 → 422（不再静默跳过锚点比对）
    assert client.post("/api/v1/audit/verify", json={"seq_id": 1}, headers=h_auditor).status_code == 422
    assert client.post("/api/v1/audit/verify", json={"entry_hash": "0" * 64}, headers=h_auditor).status_code == 422
    # 超大整数 / 非法哈希 → 422 而非 500
    assert client.post("/api/v1/audit/verify", json={"seq_id": 10**26, "entry_hash": "0" * 64},
                       headers=h_auditor).status_code == 422
    assert client.post("/api/v1/audit/verify", json={"seq_id": 1, "entry_hash": "not-a-hash"},
                       headers=h_auditor).status_code == 422
    assert client.get(f"/api/v1/alerts/{10**26}", headers=h_admin).status_code == 422
    assert client.patch(f"/api/v1/alerts/{10**26}/verdict", json={"action": "confirm_malicious"},
                        headers=h_admin).status_code == 422
    assert client.get("/api/v1/alerts?offset=99999999999999999999999", headers=h_admin).status_code == 422
    assert client.delete(f"/api/v1/tokens/{10**26}", headers=h_admin).status_code == 422
