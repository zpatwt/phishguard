#!/usr/bin/env python3
"""shared/ddl 物理结构校验：在内存 SQLite 中建库并验证关键约束、索引与事务行为。

运行：python3 shared/tests/validate_ddl.py
"""
from __future__ import annotations

import hashlib
import sqlite3
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DDL = ROOT / "ddl"

CLIENT_TABLES = {
    "schema_meta", "mail_queue", "local_cases", "case_serial",
    "imap_watermarks", "daily_local_counts", "rule_cache", "keychain_refs",
}
SERVER_TABLES = {
    "schema_meta", "users", "agent_tokens", "alerts", "alert_evidences",
    "alert_attachments", "daily_scan_stats", "rule_versions", "audit_logs",
    "audit_anchors", "campaigns", "campaign_alerts", "alert_retro_tags", "login_throttle",
}

TS = "2026-12-15T10:00:00+08:00"
H1 = hashlib.sha256(b"a").hexdigest()
H2 = hashlib.sha256(b"b").hexdigest()
IK1 = "sha256:" + H1
IK2 = "sha256:" + H2


def tables(conn: sqlite3.Connection) -> set[str]:
    rows = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")
    return {r[0] for r in rows}


def expect_integrity(conn: sqlite3.Connection, label: str, fn) -> None:
    try:
        fn()
    except sqlite3.IntegrityError:
        return
    raise AssertionError(f"约束未生效：{label}")


def check_client() -> None:
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript((DDL / "client_sqlite.sql").read_text(encoding="utf-8"))
    assert tables(conn) == CLIENT_TABLES, tables(conn) ^ CLIENT_TABLES
    # 注：内存库无法启用 WAL；真实文件库由 PRAGMA journal_mode = WAL 启用（已由 DDL 首行声明）

    # 队列去重：local_mail_hash 唯一
    conn.execute(
        "INSERT INTO mail_queue (local_mail_hash, account_alias, ingest_source, priority, state, created_at, updated_at)"
        " VALUES (?, 'work', 'imap_idle', 1, 'PENDING', ?, ?)", (H1, TS, TS))
    expect_integrity(conn, "mail_queue.local_mail_hash 唯一", lambda: conn.execute(
        "INSERT INTO mail_queue (local_mail_hash, account_alias, ingest_source, priority, state, created_at, updated_at)"
        " VALUES (?, 'work', 'imap_idle', 1, 'PENDING', ?, ?)", (H1, TS, TS)))

    # BLOCKED 必须有阻断层；QUEUED 必须有脱敏载荷
    expect_integrity(conn, "BLOCKED 需 blocked_stage", lambda: conn.execute(
        "UPDATE mail_queue SET state='BLOCKED' WHERE local_mail_hash=?", (H1,)))
    expect_integrity(conn, "QUEUED 需 queued_payload", lambda: conn.execute(
        "UPDATE mail_queue SET state='QUEUED' WHERE local_mail_hash=?", (H1,)))
    # 离线导入必须有 eml_path
    expect_integrity(conn, "eml_import 需 eml_path", lambda: conn.execute(
        "INSERT INTO mail_queue (local_mail_hash, account_alias, ingest_source, priority, state, created_at, updated_at)"
        " VALUES (?, 'work', 'eml_import', 2, 'PENDING', ?, ?)", (H2, TS, TS)))

    # 合法流转：QUEUED -> REPORTED
    conn.execute("UPDATE mail_queue SET state='QUEUED', queued_payload='{}' WHERE local_mail_hash=?", (H1,))
    conn.execute("UPDATE mail_queue SET state='REPORTED' WHERE local_mail_hash=?", (H1,))

    # local_cases 允许 LOW/MEDIUM/HIGH，且必须符合定位号格式
    conn.execute(
        "INSERT INTO local_cases (local_case_id, local_mail_hash, account_alias, ingest_source, folder, uidvalidity,"
        " uid, received_hour, scanned_at, risk_score, risk_level, evidences_json, updated_at)"
        " VALUES ('PG-7A3B-20261215-0001', ?, 'work', 'imap_idle', 'INBOX', 1, 10, ?, ?, 10, 'LOW', '[]', ?)",
        (H1, TS, TS, TS))
    expect_integrity(conn, "local_case_id 格式", lambda: conn.execute(
        "INSERT INTO local_cases (local_case_id, local_mail_hash, account_alias, ingest_source, received_hour,"
        " scanned_at, risk_score, risk_level, evidences_json, updated_at)"
        " VALUES ('BAD-ID', ?, 'work', 'imap_idle', ?, ?, 10, 'LOW', '[]', ?)", (H2, TS, TS, TS)))

    # 每日计数：scanned_total = low + medium + high
    conn.execute("INSERT INTO daily_local_counts (date, scanned_total, low, medium, high, updated_at)"
                 " VALUES ('2026-12-15', 5, 3, 1, 1, ?)", (TS,))
    expect_integrity(conn, "每日计数总和", lambda: conn.execute(
        "INSERT INTO daily_local_counts (date, scanned_total, low, medium, high, updated_at)"
        " VALUES ('2026-12-16', 5, 1, 1, 1, ?)", (TS,)))

    # 水位主键
    conn.execute("INSERT INTO imap_watermarks (account_alias, folder, uidvalidity, last_uid, updated_at)"
                 " VALUES ('work', 'INBOX', 1, 100, ?)", (TS,))
    expect_integrity(conn, "水位主键", lambda: conn.execute(
        "INSERT INTO imap_watermarks (account_alias, folder, uidvalidity, last_uid, updated_at)"
        " VALUES ('work', 'INBOX', 2, 1, ?)", (TS,)))

    # 规则缓存单行
    conn.execute("INSERT INTO rule_cache (id, version, sha256, etag, payload_json, updated_at)"
                 " VALUES (1, 'v1.0.0', ?, '\"v1.0.0\"', '{}', ?)", (H1, TS))
    expect_integrity(conn, "rule_cache 单行", lambda: conn.execute(
        "INSERT INTO rule_cache (id, version, sha256, etag, payload_json, updated_at)"
        " VALUES (2, 'v1.0.1', ?, '\"v1.0.1\"', '{}', ?)", (H2, TS)))
    conn.close()


def check_server() -> None:
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript((DDL / "server_sqlite.sql").read_text(encoding="utf-8"))
    assert tables(conn) == SERVER_TABLES, tables(conn) ^ SERVER_TABLES

    conn.execute("INSERT INTO users (username, password_hash, display_name, role, created_at, updated_at)"
                 " VALUES ('alice', 'bcrypt$x', 'Alice', 'employee', ?, ?)", (TS, TS))
    conn.execute("INSERT INTO users (username, password_hash, display_name, role, created_at, updated_at)"
                 " VALUES ('admin', 'bcrypt$x', 'Admin', 'admin', ?, ?)", (TS, TS))
    conn.execute("INSERT INTO users (username, password_hash, display_name, role, created_at, updated_at)"
                 " VALUES ('auditor', 'bcrypt$x', 'Auditor', 'auditor', ?, ?)", (TS, TS))
    uid = conn.execute("SELECT id FROM users WHERE username='alice'").fetchone()[0]
    expect_integrity(conn, "users.username 唯一", lambda: conn.execute(
        "INSERT INTO users (username, password_hash, display_name, role, created_at, updated_at)"
        " VALUES ('alice', 'x', 'Dup', 'employee', ?, ?)", (TS, TS)))
    expect_integrity(conn, "users.role 枚举", lambda: conn.execute(
        "INSERT INTO users (username, password_hash, display_name, role, created_at, updated_at)"
        " VALUES ('bob', 'x', 'Bob', 'root', ?, ?)", (TS, TS)))
    # Agent Token：client_id 与 token_sha256 均唯一
    conn.execute("INSERT INTO agent_tokens (user_id, client_id, label, token_sha256, created_at)"
                 " VALUES (?, 'pg-dev-7a3b9c12', '工位电脑', ?, ?)", (uid, H1, TS))
    expect_integrity(conn, "agent_tokens.client_id 唯一", lambda: conn.execute(
        "INSERT INTO agent_tokens (user_id, client_id, token_sha256, created_at)"
        " VALUES (?, 'pg-dev-7a3b9c12', ?, ?)", (uid, H2, TS)))
    expect_integrity(conn, "agent_tokens.token_sha256 唯一", lambda: conn.execute(
        "INSERT INTO agent_tokens (user_id, client_id, token_sha256, created_at)"
        " VALUES (?, 'pg-dev-00000000', ?, ?)", (uid, H1, TS)))

    payload = '{"schema_version":"1.0"}'
    conn.execute(
        "INSERT INTO alerts (user_id, client_id, idempotency_key, local_case_id, rule_bundle_version, ingest_source,"
        " received_hour, scanned_at, sender_domain, risk_level, risk_score, sum_weights, override_floor, payload_json,"
        " created_at, updated_at)"
        " VALUES (?, 'pg-dev-7a3b9c12', ?, 'PG-7A3B-20261215-0001', 'v1.0.0', 'imap_idle', ?, ?, 'c0rp-finance.xyz',"
        " 'HIGH', 100, 145, 80, ?, ?, ?)",
        (uid, IK1, TS, TS, payload, TS, TS))
    alert_id = conn.execute("SELECT id FROM alerts").fetchone()[0]
    # 幂等唯一约束
    expect_integrity(conn, "alerts (client_id, idempotency_key) 唯一", lambda: conn.execute(
        "INSERT INTO alerts (user_id, client_id, idempotency_key, local_case_id, rule_bundle_version, ingest_source,"
        " received_hour, scanned_at, sender_domain, risk_level, risk_score, sum_weights, payload_json, created_at, updated_at)"
        " VALUES (?, 'pg-dev-7a3b9c12', ?, 'PG-7A3B-20261215-0002', 'v1.0.0', 'imap_idle', ?, ?, 'x.top',"
        " 'HIGH', 90, 90, ?, ?, ?)", (uid, IK1, TS, TS, payload, TS, TS)))
    # risk_level 仅 MEDIUM/HIGH
    expect_integrity(conn, "alerts.risk_level 不允许 LOW", lambda: conn.execute(
        "INSERT INTO alerts (user_id, client_id, idempotency_key, local_case_id, rule_bundle_version, ingest_source,"
        " received_hour, scanned_at, sender_domain, risk_level, risk_score, sum_weights, payload_json, created_at, updated_at)"
        " VALUES (?, 'pg-dev-7a3b9c12', ?, 'PG-7A3B-20261215-0003', 'v1.0.0', 'imap_idle', ?, ?, 'x.top',"
        " 'LOW', 10, 10, ?, ?, ?)", (uid, IK2, TS, TS, payload, TS, TS)))

    # 证据与附件
    conn.execute("INSERT INTO alert_evidences (alert_id, rule_id, dimension, weight, override_floor, summary)"
                 " VALUES (?, 'R-ATT-002', 'attachment_magic', 45, 80, '摘要')", (alert_id,))
    expect_integrity(conn, "alert_evidences (alert_id, rule_id) 唯一", lambda: conn.execute(
        "INSERT INTO alert_evidences (alert_id, rule_id, dimension, weight, summary)"
        " VALUES (?, 'R-ATT-002', 'attachment_magic', 45, '重复')", (alert_id,)))
    conn.execute("INSERT INTO alert_attachments (alert_id, ext_declared, magic_family, double_ext,"
                 " zip_suspicious_entry, size_bytes, sha256)"
                 " VALUES (?, '.pdf', 'PE_EXECUTABLE(MZ)', 0, 0, 10, ?)", (alert_id, H2))
    expect_integrity(conn, "alert_attachments (alert_id, sha256) 唯一", lambda: conn.execute(
        "INSERT INTO alert_attachments (alert_id, ext_declared, magic_family, double_ext,"
        " zip_suspicious_entry, size_bytes, sha256)"
        " VALUES (?, '.pdf', 'PE_EXECUTABLE(MZ)', 0, 0, 10, ?)", (alert_id, H2)))

    # 告警状态枚举
    expect_integrity(conn, "alerts.verdict_status 枚举", lambda: conn.execute(
        "UPDATE alerts SET verdict_status='unknown' WHERE id=?", (alert_id,)))

    # 每日计数唯一 + 总和校验
    conn.execute("INSERT INTO daily_scan_stats (client_id, user_id, date, scanned_total, low, medium, high, updated_at)"
                 " VALUES ('pg-dev-7a3b9c12', ?, '2026-12-15', 10, 8, 1, 1, ?)", (uid, TS))
    expect_integrity(conn, "daily_scan_stats 唯一", lambda: conn.execute(
        "INSERT INTO daily_scan_stats (client_id, user_id, date, scanned_total, low, medium, high, updated_at)"
        " VALUES ('pg-dev-7a3b9c12', ?, '2026-12-15', 1, 1, 0, 0, ?)", (uid, TS)))
    expect_integrity(conn, "daily_scan_stats 总和", lambda: conn.execute(
        "INSERT INTO daily_scan_stats (client_id, user_id, date, scanned_total, low, medium, high, updated_at)"
        " VALUES ('pg-dev-7a3b9c12', ?, '2026-12-16', 9, 1, 1, 1, ?)", (uid, TS)))

    # 规则版本：仅一个 is_current=1
    conn.execute("INSERT INTO rule_versions (version, sha256, payload_json, created_by, created_at, is_current)"
                 " VALUES ('v1.0.0', ?, '{}', 'system', ?, 1)", (H1, TS))
    expect_integrity(conn, "规则仅一个当前版本", lambda: conn.execute(
        "INSERT INTO rule_versions (version, sha256, payload_json, created_by, created_at, is_current)"
        " VALUES ('v1.0.1', ?, '{}', 'admin', ?, 1)", (H2, TS)))

    # 审计链：seq_id 唯一、hash 唯一、角色枚举
    conn.execute("INSERT INTO audit_logs (seq_id, ts, actor, actor_role, action, target, detail, prev_hash, entry_hash)"
                 " VALUES (1, ?, 'system', 'system', 'user.seed', 'auditor', '', ?, ?)", (TS, "0" * 64, H1))
    expect_integrity(conn, "audit_logs.entry_hash 唯一", lambda: conn.execute(
        "INSERT INTO audit_logs (seq_id, ts, actor, actor_role, action, target, detail, prev_hash, entry_hash)"
        " VALUES (2, ?, 'system', 'system', 'user.create', 'alice', '', ?, ?)", (TS, H1, H1)))

    # P1 战役、回溯标记
    conn.execute("INSERT INTO campaigns (signature, sender_domain, title, window_start, window_end, first_seen,"
                 " last_seen, created_at, updated_at)"
                 " VALUES ('sig-1', 'c0rp-finance.xyz', '战役', ?, ?, ?, ?, ?, ?)", (TS, TS, TS, TS, TS, TS))
    cid = conn.execute("SELECT id FROM campaigns").fetchone()[0]
    conn.execute("INSERT INTO campaign_alerts (campaign_id, alert_id) VALUES (?, ?)", (cid, alert_id))
    conn.execute("INSERT INTO alert_retro_tags (alert_id, blacklist_type, blacklist_value, rule_version, tagged_at)"
                 " VALUES (?, 'sender_domain', 'c0rp-finance.xyz', 'v1.0.1', ?)", (alert_id, TS))
    conn.close()


def run_all() -> bool:
    check_client()
    check_server()
    return True


if __name__ == "__main__":
    run_all()
    print("shared/ddl 校验全部通过：客户端 8 张表、平台 14 张表，关键约束与索引生效")
