"""初始化与 seed：创建默认账号（含唯一审计员）与默认规则包。"""
from __future__ import annotations

from pathlib import Path
from typing import Iterable

from .audit import append_audit
from .db import connect, immediate, init_db, now_iso
from .rules_utils import seed_default_rules
from .security import hash_password

DEFAULT_ACCOUNTS = [
    ("auditor", "Auditor@12345", "Auditor", "auditor"),
    ("admin", "Admin@12345", "Security Admin", "admin"),
    ("alice", "Employee@12345", "Alice", "employee"),
    ("bob", "Employee@12345", "Bob", "employee"),
]


def seed_database(db_path: str | Path, accounts: Iterable[tuple[str, str, str, str]] | None = None) -> dict:
    """建库并写入默认账号与规则包；已存在的用户名跳过（幂等）。"""
    init_db(db_path)
    conn = connect(db_path)
    created = []
    try:
        with immediate(conn):
            existing_auditor = conn.execute("SELECT 1 FROM users WHERE role='auditor' LIMIT 1").fetchone()
            for username, password, display, role in (accounts or DEFAULT_ACCOUNTS):
                if role == "auditor" and existing_auditor and not conn.execute(
                        "SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
                    # 审计员仅允许 seed 阶段创建，且全局唯一
                    continue
                if conn.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
                    continue
                now = now_iso()
                conn.execute(
                    "INSERT INTO users (username, password_hash, display_name, role, is_active, created_at, updated_at)"
                    " VALUES (?, ?, ?, ?, 1, ?, ?)",
                    (username, hash_password(password), display, role, now, now),
                )
                append_audit(conn, actor="system", actor_role="system", action="user.seed",
                             target=username, detail=f"role={role}")
                if role == "auditor":
                    existing_auditor = True
                created.append(username)
            seed_default_rules(conn)
        return {"created_users": created, "db": str(db_path)}
    finally:
        conn.close()
