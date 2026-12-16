from __future__ import annotations

import copy
import hashlib
import json
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parents[2]
SERVER_ROOT = REPO_ROOT / "server-api"
if str(SERVER_ROOT) not in sys.path:
    sys.path.insert(0, str(SERVER_ROOT))

from app.db import connect  # noqa: E402
from app.main import create_app  # noqa: E402
from app.seed import seed_database  # noqa: E402

PASSWORDS = {"auditor": "Aud1!pass", "admin": "Adm1!pass", "alice": "Emp1!pass", "bob": "Emp1!pass"}
_SECRET = "unit-test-secret-key-0123456789abcdef-0123456789abcdef"
EXAMPLE = json.loads((REPO_ROOT / "shared" / "examples" / "alert.example.json").read_text(encoding="utf-8"))


@pytest.fixture
def app(tmp_path):
    db = tmp_path / "test.db"
    app = create_app(db_path=db, jwt_secret=_SECRET, login_max_failures=5, login_lock_seconds=60)
    seed_database(db, [
        ("auditor", PASSWORDS["auditor"], "Auditor", "auditor"),
        ("admin", PASSWORDS["admin"], "Admin", "admin"),
        ("alice", PASSWORDS["alice"], "Alice", "employee"),
        ("bob", PASSWORDS["bob"], "Bob", "employee"),
    ])
    return app


@pytest.fixture
def client(app):
    with TestClient(app) as c:
        yield c


@pytest.fixture
def db_path(app):
    return app.state.db_path


def login(client: TestClient, username: str) -> dict:
    r = client.post("/api/v1/auth/login", json={"username": username, "password": PASSWORDS[username]})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def issue_token(client: TestClient, headers: dict, user_id: int | None = None, label: str = "测试设备",
                client_id: str | None = None) -> dict:
    body = {"label": label}
    if user_id is not None:
        body["user_id"] = user_id
    if client_id is not None:
        body["client_id"] = client_id
    r = client.post("/api/v1/tokens", json=body, headers=headers)
    assert r.status_code == 201, r.text
    return r.json()


def make_alert(client_id: str, idx: int, *, sender_domain: str = "c0rp-finance.xyz",
               attachments: list | None = None, bait_tags: list[str] | None = None) -> dict:
    a = copy.deepcopy(EXAMPLE)
    a["client_id"] = client_id
    a["idempotency_key"] = "sha256:" + hashlib.sha256(f"{client_id}|{idx}".encode()).hexdigest()
    a["local_case_id"] = f"PG-A{idx % 1000:03d}-20261215-{idx % 10000:04d}"
    a["mail_meta"]["sender_domain"] = sender_domain
    if bait_tags is not None:
        a["mail_meta"]["subject_bait_tags"] = bait_tags
    if attachments is not None:
        a["indicators"]["attachments"] = attachments
    return a


def submit_alert(client: TestClient, token: str, payload: dict):
    return client.post("/api/v1/alerts", json=payload, headers={"X-Agent-Token": token})


def raw_conn(app):
    return connect(app.state.db_path)
