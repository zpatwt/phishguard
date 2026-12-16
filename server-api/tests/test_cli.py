"""运维 CLI：seed、create-user、disable-user 级联吊销、set-role 与审计联动。"""
from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from app.cli import main as cli_main
from app.main import create_app
from app.seed import seed_database


def _new_app(db):
    app = create_app(db_path=db, jwt_secret="unit-test-secret-key-0123456789abcdef-0123456789abcdef", auto_init=False)
    seed_database(db)
    return app


def test_seed_idempotent_and_cli_user_ops(tmp_path):
    db = tmp_path / "cli.db"
    app = _new_app(db)
    # 再次 seed 不重复创建
    res = seed_database(db)
    assert res["created_users"] == []
    client = TestClient(app)

    # create-user auditor 拒绝
    assert cli_main(["--db", str(db), "create-user", "--username", "x", "--password", "P@ssw0rd!", "--role", "employee"]) == 0
    assert cli_main(["--db", str(db), "create-user", "--username", "newaud", "--password", "P@ssw0rd!", "--role", "auditor"]) == 2
    # 新员工可登录
    r = client.post("/api/v1/auth/login", json={"username": "x", "password": "P@ssw0rd!"})
    assert r.status_code == 200 and r.json()["user"]["role"] == "employee"

    # 给 alice 签发 Token，disable-user 后：账号停用、Token 吊销、已发 JWT 失效、审计齐全
    h_alice = {"Authorization": "Bearer " + client.post("/api/v1/auth/login", json={"username": "alice", "password": "Employee@12345"}).json()["access_token"]}
    tok = client.post("/api/v1/tokens", json={"label": "被停用设备"}, headers=h_alice).json()
    assert cli_main(["--db", str(db), "disable-user", "--username", "alice"]) == 0
    assert client.get("/api/v1/stats/overview", headers=h_alice).status_code == 403
    assert client.get("/api/v1/rules/latest", headers={"X-Agent-Token": tok["token"]}).status_code == 401
    assert client.post("/api/v1/auth/login", json={"username": "alice", "password": "Employee@12345"}).status_code == 403

    # set-role：bob 调为 admin；不允许调整 auditor
    assert cli_main(["--db", str(db), "set-role", "--username", "bob", "--role", "admin"]) == 0
    h_bob = {"Authorization": "Bearer " + client.post("/api/v1/auth/login", json={"username": "bob", "password": "Employee@12345"}).json()["access_token"]}
    assert client.get("/api/v1/tokens", headers=h_bob).status_code == 200
    assert client.post("/api/v1/tokens", json={"label": "bob给alice", "user_id": 3}, headers=h_bob).status_code == 201
    assert cli_main(["--db", str(db), "set-role", "--username", "auditor", "--role", "admin"]) == 2

    # 审计员查看审计链：存在 disable / token.revoke / role_change
    h_auditor = {"Authorization": "Bearer " + client.post("/api/v1/auth/login", json={"username": "auditor", "password": "Auditor@12345"}).json()["access_token"]}
    logs = client.get("/api/v1/audit/logs?limit=500", headers=h_auditor).json()
    actions = {it["action"] for it in logs["items"]}
    assert {"user.disable", "token.revoke", "user.role_change", "user.create"} <= actions
    v = client.post("/api/v1/audit/verify", headers=h_auditor).json()
    assert v["valid"] is True
