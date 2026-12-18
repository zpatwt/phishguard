"""客户端本地 SQLite 存储与 4+2 队列操作（WAL）。"""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .parser import ParseError
from .pipeline import (
    DEFAULT_CLIENT_ID,
    ScanOutcome,
    TZ8,
    make_local_case_id,
    scan_bytes,
)
from .rules_engine import load_rules

REPO_ROOT = Path(__file__).resolve().parents[2]
CLIENT_DDL = REPO_ROOT / "shared" / "ddl" / "client_sqlite.sql"


def read_cached_rules(db_path: str | Path) -> dict | None:
    """只读取本地 rule_cache 里的规则包（sync-rules 拉下来的）；没有则 None，不建库。"""
    p = Path(db_path)
    if not p.exists():
        return None
    try:
        conn = sqlite3.connect(f"file:{p}?mode=ro", uri=True, timeout=5)
    except sqlite3.Error:
        return None
    try:
        row = conn.execute("SELECT payload_json FROM rule_cache WHERE id=1").fetchone()
    except sqlite3.Error:
        return None
    finally:
        conn.close()
    if not row or not row[0]:
        return None
    try:
        pkg = json.loads(row[0])
    except (TypeError, ValueError):
        return None
    return pkg if isinstance(pkg, dict) else None


def _now_iso() -> str:
    return datetime.now(TZ8).isoformat(timespec="seconds")


def _today() -> str:
    return datetime.now(TZ8).strftime("%Y-%m-%d")


class LocalStore:
    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(self.db_path), timeout=10)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA busy_timeout = 10000")
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.executescript(CLIENT_DDL.read_text(encoding="utf-8"))
        try:
            self.db_path.chmod(0o600)
        except OSError:
            pass

    def close(self) -> None:
        self.conn.close()

    def cached_rules_pkg(self) -> dict | None:
        """本地 rule_cache 里的规则包（sync-rules 已拉取）；没有则 None。"""
        try:
            row = self.conn.execute("SELECT payload_json FROM rule_cache WHERE id=1").fetchone()
        except sqlite3.Error:
            return None
        if not row or not row["payload_json"]:
            return None
        try:
            pkg = json.loads(row["payload_json"])
        except (TypeError, ValueError):
            return None
        return pkg if isinstance(pkg, dict) else None

    # ---------- 定位号序号 ----------
    def next_case_id(self, local_mail_hash: str, when: datetime | None = None) -> str:
        dt = when or datetime.now(TZ8)
        day = dt.strftime("%Y%m%d")
        cur = self.conn.execute(
            "INSERT INTO case_serial(day, last_seq) VALUES(?, 1) "
            "ON CONFLICT(day) DO UPDATE SET last_seq = last_seq + 1 RETURNING last_seq",
            (day,),
        )
        seq = int(cur.fetchone()[0])
        return make_local_case_id(local_mail_hash, when=dt, seq=seq)

    # ---------- 处理单封邮件 ----------
    def process_file(
        self,
        path: str | Path,
        *,
        account_alias: str = "local",
        client_id: str = DEFAULT_CLIENT_ID,
        ingest_source: str = "eml_import",
        rules_pkg: dict | None = None,
        priority: int | None = None,
    ) -> dict:
        p = Path(path)
        res = self.process_bytes(
            p.read_bytes(),
            account_alias=account_alias,
            client_id=client_id,
            ingest_source=ingest_source,
            eml_path=str(p.resolve()),
            rules_pkg=rules_pkg,
            priority=priority,
        )
        res["file"] = str(p)
        return res

    def process_bytes(
        self,
        raw: bytes,
        *,
        account_alias: str = "local",
        client_id: str = DEFAULT_CLIENT_ID,
        ingest_source: str = "imap_poll",
        folder: str | None = None,
        uidvalidity: int | None = None,
        uid: int | None = None,
        eml_path: str | None = None,
        rules_pkg: dict | None = None,
        priority: int | None = None,
    ) -> dict:
        """处理一封原始邮件字节：去重 → 入队 → 解析评分 → 落库（在线 IMAP 与离线导入共用）。"""
        import hashlib

        local_hash = hashlib.sha256(raw).hexdigest()
        existing = self.conn.execute(
            "SELECT id, state, local_case_id FROM mail_queue WHERE local_mail_hash=?", (local_hash,)
        ).fetchone()
        if existing:
            return {"duplicate": True, "id": existing["id"], "state": existing["state"],
                    "local_case_id": existing["local_case_id"], "folder": folder, "uid": uid}

        rules_pkg = rules_pkg or self.cached_rules_pkg() or load_rules()
        now = _now_iso()
        case_id = self.next_case_id(local_hash)
        prio = priority if priority in (1, 2) else (1 if ingest_source in ("imap_idle", "imap_poll") else 2)
        self.conn.execute(
            "INSERT INTO mail_queue (local_mail_hash, local_case_id, account_alias, ingest_source, priority, state,"
            " folder, uidvalidity, uid, eml_path, created_at, updated_at)"
            " VALUES (?, ?, ?, ?, ?, 'PENDING', ?, ?, ?, ?, ?, ?)",
            (local_hash, case_id, account_alias, ingest_source, prio,
             folder, uidvalidity, uid, eml_path, now, now),
        )
        self.conn.commit()

        outcome: ScanOutcome = scan_bytes(
            raw, rules_pkg, client_id=client_id, ingest_source=ingest_source,
            local_case_id=case_id, scanned_at=now,
        )
        self._apply_outcome(outcome, raw, eml_path=eml_path, account_alias=account_alias,
                            ingest_source=ingest_source, folder=folder,
                            uidvalidity=uidvalidity, uid=uid)
        row = self.conn.execute("SELECT state, local_case_id, risk_level, risk_score FROM mail_queue WHERE local_case_id=?",
                                (case_id,)).fetchone()
        return {
            "duplicate": False,
            "local_case_id": outcome.local_case_id,
            "state": row["state"],
            "risk_level": row["risk_level"],
            "risk_score": row["risk_score"],
            "fail_stage": outcome.fail_stage,
            "blocked_stage": outcome.blocked_stage,
            "skipped_oversize": outcome.skipped_oversize,
            "rules": outcome.verdict.rule_ids if outcome.verdict else [],
            "folder": folder,
            "uid": uid,
        }

    def process_imap_bytes(
        self,
        raw: bytes,
        *,
        account_alias: str = "local",
        client_id: str = DEFAULT_CLIENT_ID,
        ingest_source: str = "imap_poll",
        folder: str = "INBOX",
        uidvalidity: int = 0,
        uid: int = 0,
        rules_pkg: dict | None = None,
    ) -> dict:
        """处理一封本机在线拉取（IMAP）的邮件字节。

        红线：邮件原文只在内存里过一遇，**不落盘**——不设 eml_path、也不写临时文件。
        `mail_queue` 与 `local_cases` 都写上 (folder, uidvalidity, uid)，
        后续隔离移动和定位号反查靠这三个字段回到原信。
        """
        return self.process_bytes(
            raw,
            account_alias=account_alias,
            client_id=client_id,
            ingest_source=ingest_source,
            folder=folder,
            uidvalidity=uidvalidity,
            uid=uid,
            eml_path=None,
            rules_pkg=rules_pkg,
        )

    def _apply_outcome(self, out: ScanOutcome, raw: bytes, *, eml_path: str | None, account_alias: str,
                       ingest_source: str = "eml_import", folder: str | None = None,
                       uidvalidity: int | None = None, uid: int | None = None) -> None:
        now = _now_iso()
        parsed = out.parsed
        verdict = out.verdict
        if out.state == "FAILED":
            self.conn.execute(
                "UPDATE mail_queue SET state='FAILED', fail_stage=?, updated_at=? WHERE local_case_id=?",
                (out.fail_stage or "PARSE", now, out.local_case_id),
            )
            self.conn.commit()
            return
        scanned_at = (out.alert or {}).get("scanned_at") if out.alert else now
        if not scanned_at:
            scanned_at = now
        counted = 1 if verdict is not None and out.state in ("SCANNED", "QUEUED", "BLOCKED") else 0
        self.conn.execute(
            "UPDATE mail_queue SET state=?, fail_stage=?, risk_score=?, risk_level=?, scanned_at=?,"
            " queued_payload=?, blocked_stage=?, blocked_reason=?, counted=?, updated_at=? WHERE local_case_id=?",
            (
                out.state,
                None,
                verdict.risk_score if verdict else None,
                verdict.risk_level if verdict else None,
                scanned_at,
                json.dumps(out.alert, ensure_ascii=False) if out.state == "QUEUED" and out.alert else None,
                out.blocked_stage,
                out.reason if out.state == "BLOCKED" else None,
                counted,
                now,
                out.local_case_id,
            ),
        )
        # 本地定位映射（仅本地；不含正文/原文件名）
        if parsed is not None and verdict is not None:
            ev_json = json.dumps(verdict.evidences, ensure_ascii=False)
            self.conn.execute(
                "INSERT OR REPLACE INTO local_cases (local_case_id, local_mail_hash, account_alias, ingest_source,"
                " folder, uidvalidity, uid, eml_path, message_id, received_hour, scanned_at, risk_score, risk_level,"
                " evidences_json, is_quarantined, updated_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)",
                (
                    out.local_case_id, out.local_mail_hash, account_alias, ingest_source,
                    folder, uidvalidity, uid, eml_path, parsed.message_id, parsed.received_hour, scanned_at,
                    verdict.risk_score, verdict.risk_level, ev_json, now,
                ),
            )
            # 本地每日扫描计数（仅数字、按天汇总；低危不逐封上报，平台只接收纯数字）
            if counted:
                date = scanned_at[:10]
                low_inc = 1 if verdict.risk_level == "LOW" else 0
                med_inc = 1 if verdict.risk_level == "MEDIUM" else 0
                high_inc = 1 if verdict.risk_level == "HIGH" else 0
                self.conn.execute(
                    "INSERT INTO daily_local_counts (date, scanned_total, low, medium, high, updated_at)"
                    " VALUES (?, 1, ?, ?, ?, ?)"
                    " ON CONFLICT(date) DO UPDATE SET scanned_total = scanned_total + 1,"
                    " low = low + excluded.low, medium = medium + excluded.medium, high = high + excluded.high,"
                    " updated_at = excluded.updated_at",
                    (date, low_inc, med_inc, high_inc, now),
                )
        self.conn.commit()

    # ---------- 反查 ----------
    def lookup(self, local_case_id: str) -> dict | None:
        row = self.conn.execute(
            "SELECT c.*, q.state, q.folder AS q_folder, q.uid AS q_uid, q.uidvalidity AS q_uidvalidity"
            " FROM local_cases c LEFT JOIN mail_queue q ON q.local_mail_hash = c.local_mail_hash"
            " WHERE c.local_case_id = ?", (local_case_id,)
        ).fetchone()
        if not row:
            return None
        return dict(row)

    def list_queued(self) -> list[dict]:
        rows = self.conn.execute(
            "SELECT local_case_id, queued_payload FROM mail_queue WHERE state='QUEUED' ORDER BY priority, created_at"
        ).fetchall()
        out = []
        for r in rows:
            payload = json.loads(r["queued_payload"]) if r["queued_payload"] else None
            out.append({"local_case_id": r["local_case_id"], "payload": payload})
        return out

    def mark_reported(self, local_case_id: str) -> None:
        self.conn.execute("UPDATE mail_queue SET state='REPORTED', updated_at=? WHERE local_case_id=?",
                          (_now_iso(), local_case_id))
        self.conn.commit()

    def daily_counts(self, date: str | None = None) -> dict | None:
        row = self.conn.execute("SELECT * FROM daily_local_counts WHERE date=?", (date or _today(),)).fetchone()
        return dict(row) if row else None

    # ---------- IMAP 水位（按账号别名 + 文件夹） ----------
    def get_watermark(self, account_alias: str, folder: str = "INBOX") -> dict | None:
        row = self.conn.execute(
            "SELECT uidvalidity, last_uid, updated_at FROM imap_watermarks"
            " WHERE account_alias=? AND folder=?",
            (account_alias, folder),
        ).fetchone()
        return dict(row) if row else None

    def set_watermark(self, account_alias: str, folder: str, uidvalidity: int, last_uid: int) -> None:
        """写入/更新水位：同一 (账号别名, 文件夹) 只保留一行，UIDVALIDITY 变化时由调用方归零重建。"""
        self.conn.execute(
            "INSERT INTO imap_watermarks (account_alias, folder, uidvalidity, last_uid, updated_at)"
            " VALUES (?, ?, ?, ?, ?)"
            " ON CONFLICT(account_alias, folder) DO UPDATE SET uidvalidity=excluded.uidvalidity,"
            " last_uid=excluded.last_uid, updated_at=excluded.updated_at",
            (account_alias, folder, int(uidvalidity), int(last_uid), _now_iso()),
        )
        self.conn.commit()
