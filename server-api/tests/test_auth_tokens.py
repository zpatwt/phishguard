"""登录、JWT 即时停用、登录限流、Token 生命周期与 RBAC。"""
from __future__ import annotations

from conftest import PASSWORDS, issue_token, login, raw_conn


def test_login_success_and_failure(client):
    r = client.post("/api/v1/auth/login", json={"username": "admin", "password": PASSWORDS["admin"]})
    assert r.status_code == 200
    body = r.json()
    assert body["token_type"] == "bearer" and body["expires_in"] == 7200
    assert body["user"]["role"] == "admin"
    assert "password" not in str(body["user"])

    r = client.post("/api/v1/auth/login", json={"username": "admin", "password": "wrong"})
    assert r.status_code == 401 and "detail" in r.json()
    r = client.post("/api/v1/auth/login", json={"username": "admin"})
    assert r.status_code == 422 and isinstance(r.json()["detail"], str)


def test_login_throttle_429(app, client):
    # create_app fixture sets login_max_failures=5；第 5 次失败触发 429 锁定
    last = None
    for _ in range(5):
        last = client.post("/api/v1/auth/login", json={"username": "bob", "password": "bad"})
    assert last.status_code == 429
    # 正确密码在锁定期内也被拒绝
    r = client.post("/api/v1/auth/login", json={"username": "bob", "password": PASSWORDS["bob"]})
    assert r.status_code == 429


def test_disabled_account_blocks_web_and_agent(app, client):
    h_alice = login(client, "alice")
    tok = issue_token(client, h_alice, label="工位电脑")
    agent_headers = {"X-Agent-Token": tok["token"]}
    assert client.get("/api/v1/rules/latest", headers=agent_headers).status_code == 200
    # 停用 alice：已有 JWT 立即失效（每次请求核验 is_active），Agent 立即 401
    conn = raw_conn(app)
    conn.execute("UPDATE users SET is_active=0 WHERE username='alice'")
    conn.close()
    assert client.get("/api/v1/stats/overview", headers=h_alice).status_code == 403
    assert client.get("/api/v1/rules/latest", headers=agent_headers).status_code == 401
    # 停用账号登录 403
    r = client.post("/api/v1/auth/login", json={"username": "alice", "password": PASSWORDS["alice"]})
    assert r.status_code == 403


def test_token_lifecycle_and_visibility(client):
    h_alice = login(client, "alice")
    h_admin = login(client, "admin")
    h_auditor = login(client, "auditor")

    r = client.get("/api/v1/tokens", headers=h_alice)
    assert r.status_code == 200 and r.json()["total"] == 0

    tok = issue_token(client, h_alice, label="工位电脑")
    assert tok["client_id"].startswith("pg-dev-") and len(tok["client_id"]) >= 15
    assert tok["token"] and tok["user_id"] == 3  # alice id

    # 列表绝不返回明文或哈希
    r = client.get("/api/v1/tokens", headers=h_alice)
    items = r.json()["items"]
    assert len(items) == 1 and items[0]["client_id"] == tok["client_id"]
    assert "token" not in items[0] and "token_sha256" not in items[0]

    # 员工不能给他人签发；管理员可以
    r = client.post("/api/v1/tokens", json={"label": "x", "user_id": 4}, headers=h_alice)
    assert r.status_code == 403
    tok_bob = issue_token(client, h_admin, user_id=4, label="Bob 电脑")
    assert tok_bob["user_id"] == 4

    # 员工只看到自己的设备；管理员可按 user_id 过滤
    assert client.get("/api/v1/tokens", headers=h_alice).json()["total"] == 1
    assert client.get("/api/v1/tokens", headers=h_admin).json()["total"] == 2
    assert client.get("/api/v1/tokens?user_id=4", headers=h_admin).json()["total"] == 1

    # 审计员禁止访问 Token 管理
    assert client.get("/api/v1/tokens", headers=h_auditor).status_code == 403
    assert client.post("/api/v1/tokens", json={"label": "x"}, headers=h_auditor).status_code == 403

    # 手动指定 client_id：成功一次，重复 409
    manual = issue_token(client, h_admin, user_id=3, label="手工设备", client_id="pg-dev-deadbeef")
    r = client.post("/api/v1/tokens", json={"label": "重复", "client_id": "pg-dev-deadbeef"}, headers=h_admin)
    assert r.status_code == 409

    # 员工不能吊销他人设备（隐藏存在性 404）；可吊销自己的
    r = client.delete(f"/api/v1/tokens/{tok_bob['id']}", headers=h_alice)
    assert r.status_code == 404
    r = client.delete(f"/api/v1/tokens/{manual['id']}", headers=h_alice)
    assert r.status_code == 200 and r.json()["revoked"] is True
    # 吊销后 Agent Token 立即 401
    assert client.get("/api/v1/rules/latest", headers={"X-Agent-Token": manual["token"]}).status_code == 401
    # 已吊销列表默认隐藏，include_revoked=true 可见
    assert client.get("/api/v1/tokens", headers=h_alice).json()["total"] == 1
    assert client.get("/api/v1/tokens?include_revoked=true", headers=h_alice).json()["total"] == 2


def test_unauthenticated_requests(client):
    assert client.get("/api/v1/tokens").status_code == 401
    assert client.get("/api/v1/alerts").status_code == 401
    assert client.post("/api/v1/alerts", json={}, headers={"X-Agent-Token": "nope"}).status_code == 401
    assert client.get("/api/v1/audit/logs", headers={"Authorization": "Bearer bad"}).status_code == 401


def test_users_list_admin_only_and_no_password_hash(client):
    h_admin = login(client, "admin")
    h_alice = login(client, "alice")
    h_auditor = login(client, "auditor")

    r = client.get("/api/v1/users", headers=h_admin)
    assert r.status_code == 200
    body = r.json()
    assert body["total"] == 4
    by_name = {u["username"]: u for u in body["items"]}
    assert by_name["alice"]["id"] == 3 and by_name["alice"]["role"] == "employee"
    assert by_name["bob"]["id"] == 4
    assert all(set(u) == {"id", "username", "display_name", "role", "is_active"} for u in body["items"])
    assert "password" not in r.text.lower() and "hash" not in r.text.lower()

    r = client.get("/api/v1/users?role=employee", headers=h_admin)
    assert [u["username"] for u in r.json()["items"]] == ["alice", "bob"]
    assert client.get("/api/v1/users?role=superuser", headers=h_admin).status_code == 422

    assert client.get("/api/v1/users", headers=h_alice).status_code == 403
    assert client.get("/api/v1/users", headers=h_auditor).status_code == 403
    assert client.get("/api/v1/users").status_code == 401
