"""密码、JWT、Token 与 client_id 生成。"""
from __future__ import annotations

import hashlib
import re
import secrets
from datetime import datetime, timezone

import bcrypt
import jwt

from .config import JWT_TTL_SECONDS


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12)).decode("ascii")


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("ascii"))
    except Exception:
        return False


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def create_jwt(user: dict, secret: str, now: datetime | None = None) -> str:
    iat = int((now or datetime.now(timezone.utc)).timestamp())
    payload = {
        "sub": user["username"],
        "uid": int(user["id"]),
        "role": user["role"],
        "iat": iat,
        "exp": iat + JWT_TTL_SECONDS,
    }
    return jwt.encode(payload, secret, algorithm="HS256")


def decode_jwt(token: str, secret: str) -> dict | None:
    try:
        return jwt.decode(token, secret, algorithms=["HS256"])
    except Exception:
        return None


def new_agent_token() -> str:
    return "pgat_" + secrets.token_urlsafe(32)


def new_pair_token() -> str:
    # 不以 '-' 开头：CLI 里 `--token <值>` 以 '-' 开头会被 argparse 当选项
    while True:
        value = secrets.token_urlsafe(32)
        if not value.startswith("-"):
            return value


CLIENT_ID_RE = re.compile(r"^[A-Za-z0-9._-]{3,64}$")
CLIENT_ID_AUTO_RE = re.compile(r"^pg-dev-[0-9a-f]{8,}$")


def generate_client_id(conn) -> str:
    for _ in range(10):
        cid = "pg-dev-" + secrets.token_hex(4)
        row = conn.execute("SELECT 1 FROM agent_tokens WHERE client_id=?", (cid,)).fetchone()
        if not row:
            return cid
    # 极端兜底：加长随机串
    return "pg-dev-" + secrets.token_hex(8)
