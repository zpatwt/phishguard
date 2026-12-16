"""审计哈希链：规范化 JSON、追加、校验与锚点。"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from typing import Any

from .db import now_iso

ZERO_HASH = "0" * 64
AUDIT_KEYS = ("seq_id", "ts", "actor", "actor_role", "action", "target", "detail", "prev_hash")


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def compute_entry_hash(seq_id: int, ts: str, actor: str, actor_role: str, action: str, target: str,
                       detail: str, prev_hash: str) -> str:
    payload = {
        "seq_id": seq_id, "ts": ts, "actor": actor, "actor_role": actor_role, "action": action,
        "target": target, "detail": detail, "prev_hash": prev_hash,
    }
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def latest(conn: sqlite3.Connection) -> tuple[int, str]:
    row = conn.execute("SELECT seq_id, entry_hash FROM audit_logs ORDER BY seq_id DESC LIMIT 1").fetchone()
    if not row:
        return 0, ZERO_HASH
    return int(row["seq_id"]), str(row["entry_hash"])


def append_audit(conn: sqlite3.Connection, *, actor: str, actor_role: str, action: str, target: str,
                 detail: str = "", ts: str | None = None) -> int:
    """追加一条审计日志。必须在写事务（BEGIN IMMEDIATE）内调用，以保证强串行化。"""
    last_seq, prev_hash = latest(conn)
    seq_id = last_seq + 1
    ts = ts or now_iso()
    entry_hash = compute_entry_hash(seq_id, ts, actor, actor_role, action, target, detail, prev_hash)
    conn.execute(
        "INSERT INTO audit_logs (seq_id, ts, actor, actor_role, action, target, detail, prev_hash, entry_hash)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (seq_id, ts, actor, actor_role, action, target, detail, prev_hash, entry_hash),
    )
    return seq_id


def verify_chain(conn: sqlite3.Connection, anchor_seq: int | None = None, anchor_hash: str | None = None) -> dict:
    rows = conn.execute("SELECT * FROM audit_logs ORDER BY seq_id ASC").fetchall()
    valid = True
    first_invalid: int | None = None
    reason: str | None = None
    prev_hash = ZERO_HASH
    expected_seq = 1

    for row in rows:
        seq = int(row["seq_id"])
        rec_hash = compute_entry_hash(seq, row["ts"], row["actor"], row["actor_role"], row["action"],
                                      row["target"], row["detail"], row["prev_hash"])
        problem: str | None = None
        if seq != expected_seq:
            problem = "missing_seq"
            first_invalid = seq - 1 if seq > expected_seq else seq
            if seq > expected_seq:
                first_invalid = expected_seq
        elif row["prev_hash"] != prev_hash:
            problem = "broken_prev_hash"
            first_invalid = seq
        elif rec_hash != row["entry_hash"]:
            problem = "tampered_entry_hash"
            first_invalid = seq
        if problem:
            valid = False
            reason = problem
            if first_invalid is None:
                first_invalid = seq
            break
        prev_hash = row["entry_hash"]
        expected_seq = seq + 1

    anchor_match: bool | None = None
    if anchor_seq is not None and anchor_hash is not None:
        found = conn.execute("SELECT entry_hash FROM audit_logs WHERE seq_id=?", (anchor_seq,)).fetchone()
        if found is None:
            anchor_match = False
            if valid:
                valid = False
                first_invalid = anchor_seq
                reason = "anchor_truncated"
            else:
                reason = reason or "anchor_mismatch"
        elif found["entry_hash"] != anchor_hash:
            anchor_match = False
            if valid:
                valid = False
                first_invalid = anchor_seq
                reason = "anchor_mismatch"
        else:
            # 锚点存在且匹配；若链在锚点之前已损坏则 valid 仍为 False
            anchor_match = True
            if not valid and reason is None:
                reason = "chain_invalid"

    return {
        "valid": valid,
        "checked_entries": len(rows),
        "first_invalid_seq": first_invalid,
        "reason": reason,
        "anchor_match": anchor_match,
    }
