"""运维命令行：init-db / seed / create-user / disable-user / set-role。

所有账号与角色变更写入同一审计哈希链，并与业务变更处于同一 BEGIN IMMEDIATE 事务。
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .audit import append_audit
from .config import DEFAULT_DB_PATH
from .db import connect, immediate, init_db, now_iso
from .rules_utils import seed_default_rules
from .security import hash_password
from .seed import DEFAULT_ACCOUNTS, seed_database


def _ensure_db(db: str) -> None:
    p = Path(db)
    if not p.exists():
        init_db(p)
    else:
        init_db(p)


def cmd_init_db(args) -> int:
    init_db(args.db)
    print(f"数据库已初始化: {args.db}")
    return 0


def cmd_seed(args) -> int:
    accounts = [
        (args.auditor, args.auditor_password, "Auditor", "auditor"),
        (args.admin, args.admin_password, "Security Admin", "admin"),
        (args.employee, args.employee_password, "Alice", "employee"),
        (args.employee2, args.employee2_password, "Bob", "employee"),
    ]
    res = seed_database(args.db, accounts)
    print(f"seed 完成: {args.db}，新建账号 {res['created_users']}")
    return 0


def cmd_create_user(args) -> int:
    if args.role == "auditor":
        print("审计员仅允许在 seed 阶段创建", file=sys.stderr)
        return 2
    _ensure_db(args.db)
    conn = connect(args.db)
    try:
        with immediate(conn):
            if conn.execute("SELECT 1 FROM users WHERE username=?", (args.username,)).fetchone():
                print(f"用户名已存在: {args.username}", file=sys.stderr)
                return 3
            now = now_iso()
            conn.execute(
                "INSERT INTO users (username, password_hash, display_name, role, is_active, created_at, updated_at)"
                " VALUES (?, ?, ?, ?, 1, ?, ?)",
                (args.username, hash_password(args.password), args.display_name or args.username, args.role, now, now),
            )
            append_audit(conn, actor="ops", actor_role="system", action="user.create",
                         target=args.username, detail=f"role={args.role}")
        print(f"已创建用户: {args.username} ({args.role})")
        return 0
    finally:
        conn.close()


def cmd_disable_user(args) -> int:
    _ensure_db(args.db)
    conn = connect(args.db)
    try:
        row = conn.execute("SELECT * FROM users WHERE username=?", (args.username,)).fetchone()
        if not row:
            print(f"用户不存在: {args.username}", file=sys.stderr)
            return 3
        if row["role"] == "auditor":
            print("不允许停用审计员账号", file=sys.stderr)
            return 2
        now = now_iso()
        with immediate(conn):
            conn.execute("UPDATE users SET is_active=0, updated_at=? WHERE username=?", (now, args.username))
            toks = conn.execute("SELECT id, client_id FROM agent_tokens WHERE user_id=? AND revoked=0", (row["id"],)).fetchall()
            for t in toks:
                conn.execute("UPDATE agent_tokens SET revoked=1, revoked_at=? WHERE id=?", (now, t["id"]))
                append_audit(conn, actor="ops", actor_role="system", action="token.revoke",
                             target=t["client_id"], detail=f"账号 {args.username} 停用级联吊销")
            append_audit(conn, actor="ops", actor_role="system", action="user.disable",
                         target=args.username, detail=f"cascade_revoked={len(toks)}")
        print(f"已停用账号: {args.username}，级联吊销 Token {len(toks)} 个")
        return 0
    finally:
        conn.close()


def cmd_set_role(args) -> int:
    if args.role not in ("employee", "admin"):
        print("仅允许在 employee / admin 之间调整角色", file=sys.stderr)
        return 2
    _ensure_db(args.db)
    conn = connect(args.db)
    try:
        row = conn.execute("SELECT * FROM users WHERE username=?", (args.username,)).fetchone()
        if not row:
            print(f"用户不存在: {args.username}", file=sys.stderr)
            return 3
        if row["role"] == "auditor":
            print("不允许修改审计员角色", file=sys.stderr)
            return 2
        now = now_iso()
        with immediate(conn):
            conn.execute("UPDATE users SET role=?, updated_at=? WHERE username=?", (args.role, now, args.username))
            append_audit(conn, actor="ops", actor_role="system", action="user.role_change",
                         target=args.username, detail=f"{row['role']}->{args.role}")
        print(f"已调整角色: {args.username} -> {args.role}")
        return 0
    finally:
        conn.close()


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="phishguard-admin", description="PhishGuard 服务端运维命令")
    ap.add_argument("--db", default=str(DEFAULT_DB_PATH), help="平台 SQLite 路径")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("init-db", help="建库与建索引")
    p.set_defaults(func=cmd_init_db)

    p = sub.add_parser("seed", help="初始化默认账号（含唯一审计员）与默认规则包")
    p.add_argument("--auditor", default=DEFAULT_ACCOUNTS[0][0])
    p.add_argument("--auditor-password", default=DEFAULT_ACCOUNTS[0][1])
    p.add_argument("--admin", default=DEFAULT_ACCOUNTS[1][0])
    p.add_argument("--admin-password", default=DEFAULT_ACCOUNTS[1][1])
    p.add_argument("--employee", default=DEFAULT_ACCOUNTS[2][0])
    p.add_argument("--employee-password", default=DEFAULT_ACCOUNTS[2][1])
    p.add_argument("--employee2", default=DEFAULT_ACCOUNTS[3][0])
    p.add_argument("--employee2-password", default=DEFAULT_ACCOUNTS[3][1])
    p.set_defaults(func=cmd_seed)

    p = sub.add_parser("create-user", help="创建员工或管理员账号")
    p.add_argument("--username", required=True)
    p.add_argument("--password", required=True)
    p.add_argument("--display-name", default=None)
    p.add_argument("--role", choices=["employee", "admin", "auditor"], default="employee")
    p.set_defaults(func=cmd_create_user)

    p = sub.add_parser("disable-user", help="停用账号并级联吊销名下全部 Agent Token")
    p.add_argument("--username", required=True)
    p.set_defaults(func=cmd_disable_user)

    p = sub.add_parser("set-role", help="调整员工/管理员角色")
    p.add_argument("--username", required=True)
    p.add_argument("--role", choices=["employee", "admin", "auditor"], required=True)
    p.set_defaults(func=cmd_set_role)
    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    return int(args.func(args) or 0)


if __name__ == "__main__":
    raise SystemExit(main())
