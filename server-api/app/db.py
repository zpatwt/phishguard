"""SQLite 数据访问：连接、事务与初始化。"""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .config import SERVER_DDL_PATH

TZ8 = timezone(timedelta(hours=8))


def now_iso() -> str:
    return datetime.now(TZ8).isoformat(timespec="seconds")


def today_str() -> str:
    return datetime.now(TZ8).strftime("%Y-%m-%d")


def connect(db_path: str | Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), timeout=30.0, isolation_level=None, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 30000")
    return conn


def init_db(db_path: str | Path) -> None:
    p = Path(db_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    conn = connect(p)
    try:
        conn.executescript(SERVER_DDL_PATH.read_text(encoding="utf-8"))
        try:
            p.chmod(0o600)
        except OSError:
            pass
    finally:
        conn.close()


@contextmanager
def immediate(conn: sqlite3.Connection):
    """显式 BEGIN IMMEDIATE 排他写事务：用于审计链、规则发布、拉黑等强一致场景。"""
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
    except Exception:
        conn.execute("ROLLBACK")
        raise
    else:
        conn.execute("COMMIT")
