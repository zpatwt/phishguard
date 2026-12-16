"""IMAP 只读接入器（在线模式核心协议路径）。

- 支持 IMAPS 直连或 STARTTLS；
- 163 登录后、选择文件夹前发送 RFC 2971 ID 命令；
- 默认 EXAMINE 只读 + BODY.PEEK[]，不改变已读状态；
- 防护模式隔离：UID MOVE，降级为 UID COPY + STORE \\Deleted + UID EXPUNGE <uid>。
"""
from __future__ import annotations

import imaplib
import re
import ssl
from dataclasses import dataclass
from typing import Any


@dataclass
class ImapConfig:
    host: str = "127.0.0.1"
    port: int = 31143
    use_ssl: bool = False
    starttls: bool = True
    verify_cert: bool = True
    user: str = "agent"
    password: str = "testpass"
    timeout: int = 20
    send_id: bool = False  # 163 等需要；沙箱可选


class ReadOnlyImap:
    def __init__(self, cfg: ImapConfig):
        self.cfg = cfg
        self.conn: imaplib.IMAP4 | None = None
        self.capabilities: set[str] = set()

    def connect(self) -> "ReadOnlyImap":
        ctx = ssl.create_default_context()
        if not self.cfg.verify_cert:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        if self.cfg.use_ssl:
            conn = imaplib.IMAP4_SSL(self.cfg.host, self.cfg.port, ssl_context=ctx, timeout=self.cfg.timeout)
        else:
            conn = imaplib.IMAP4(self.cfg.host, self.cfg.port, timeout=self.cfg.timeout)
            if self.cfg.starttls:
                conn.starttls(ssl_context=ctx)
        typ, _ = conn.login(self.cfg.user, self.cfg.password)
        if typ != "OK":
            raise RuntimeError("IMAP LOGIN failed")
        self.conn = conn
        if self.cfg.send_id or self.cfg.host.endswith("163.com"):
            self.send_id()
        self.refresh_capabilities()
        return self

    def send_id(self) -> None:
        assert self.conn is not None
        try:
            self.conn.xatom("ID", '("name" "PhishGuard" "version" "1.0" "vendor" "PhishGuard")')
        except Exception:
            # 某些 imaplib 版本无 xatom，使用底层命令
            tag = self.conn._new_tag()
            self.conn.send(tag + b' ID ("name" "PhishGuard" "version" "1.0")\r\n')
            self.conn.readline()

    def refresh_capabilities(self) -> None:
        assert self.conn is not None
        typ, data = self.conn.capability()
        caps: set[str] = set()
        for item in data or []:
            if isinstance(item, bytes):
                caps.update(x.decode(errors="ignore").upper() for x in item.split())
        self.capabilities = caps

    def close(self) -> None:
        if self.conn is not None:
            try:
                self.conn.logout()
            except Exception:
                pass
            self.conn = None

    # ---------- 水位与只读拉取 ----------
    def examine(self, folder: str = "INBOX") -> int:
        """只读打开文件夹，返回 UIDVALIDITY。"""
        assert self.conn is not None
        typ, data = self.conn.select(folder, readonly=True)
        if typ != "OK":
            raise RuntimeError(f"EXAMINE {folder} failed: {data}")
        uidvalidity = 0
        try:
            resp = self.conn.response("UIDVALIDITY")
            if resp and resp[1] and resp[1][0]:
                uidvalidity = int(resp[1][0])
            elif data and data[0]:
                uidvalidity = int(data[0])
        except Exception:
            uidvalidity = 0
        return uidvalidity

    def search_uids(self, criterion: str = "ALL") -> list[int]:
        assert self.conn is not None
        typ, data = self.conn.uid("SEARCH", None, criterion)
        if typ != "OK":
            return []
        return [int(x) for x in (data[0] or b"").split() if x.isdigit()]

    def search_uids_after(self, last_uid: int) -> list[int]:
        if last_uid <= 0:
            return self.search_uids("ALL")
        return [u for u in self.search_uids("ALL") if u > last_uid]

    def fetch_peek(self, uid: int) -> bytes | None:
        """只读拉取整封邮件（BODY.PEEK[]，不改变 \\Seen）。"""
        assert self.conn is not None
        typ, data = self.conn.uid("FETCH", str(uid), "(BODY.PEEK[] FLAGS INTERNALDATE)")
        if typ != "OK" or not data:
            return None
        for item in data:
            if isinstance(item, tuple) and len(item) >= 2 and isinstance(item[1], (bytes, bytearray)):
                return bytes(item[1])
        return None

    def fetch_headers_peek(self, uid: int) -> bytes | None:
        assert self.conn is not None
        typ, data = self.conn.uid("FETCH", str(uid), "(BODY.PEEK[HEADER.FIELDS (FROM SUBJECT DATE)])")
        if typ != "OK" or not data:
            return None
        for item in data:
            if isinstance(item, tuple) and len(item) >= 2 and isinstance(item[1], (bytes, bytearray)):
                return bytes(item[1])
        return None

    # ---------- 隔离移动 ----------
    def ensure_folder(self, folder: str = "PhishGuard-Quarantine") -> None:
        assert self.conn is not None
        self.conn.create(f'"{folder}"')

    def move_to_quarantine(self, uid: int, folder: str = "PhishGuard-Quarantine") -> tuple[int | None, str]:
        """将指定 UID 移入隔离夹。返回 (新 UID 或 None, 方式说明)。"""
        assert self.conn is not None
        try:
            self.conn.select("INBOX", readonly=False)
        except Exception:
            pass
        if "MOVE" in self.capabilities:
            typ, data = self.conn.uid("MOVE", str(uid), f'"{folder}"')
            if typ == "OK":
                new_uid = self._parse_copyuid(data, uid)
                return new_uid, "MOVE"
        typ, data = self.conn.uid("COPY", str(uid), f'"{folder}"')
        if typ != "OK":
            raise RuntimeError(f"UID COPY failed: {data}")
        new_uid = self._parse_copyuid(data, uid)
        self.conn.uid("STORE", str(uid), "+FLAGS.SILENT", "(\\Deleted)")
        self.conn.uid("EXPUNGE", str(uid))
        return new_uid, "COPY+EXPUNGE"

    @staticmethod
    def _parse_copyuid(data: Any, uid: int) -> int | None:
        for item in data or []:
            if isinstance(item, bytes):
                m = re.search(rb"COPYUID\s+\d+\s+(\d+)\s+(\d+)", item + b" " + (data[0] if isinstance(data, list) and data and isinstance(data[0], bytes) else b""))
                if m:
                    try:
                        src = int(m.group(1))
                        dst = int(m.group(2))
                        if src == uid:
                            return dst
                    except ValueError:
                        pass
        return None
