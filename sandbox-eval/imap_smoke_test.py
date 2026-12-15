#!/usr/bin/env python3
"""PhishGuard 本地 Dovecot 沙箱 IMAP 连通性与关键命令冒烟测试。

只使用 Python 标准库，测试内容：
1. IMAP 连接 + STARTTLS + 登录
2. RFC 2971 ID 命令（163 兼容路径）
3. EXAMINE 只读 + UID FETCH BODY.PEEK[]，不改变 \\Seen 状态
4. IDLE 长连接接收新邮件 EXISTS 推送
5. 隔离夹 CREATE + UID MOVE
6. UIDPLUS 下的 UID STORE \\Deleted + UID EXPUNGE

默认连接 docker-compose 启动的本地 Dovecot 沙箱：
    docker compose -f sandbox-eval/docker-compose.yml up -d
    python3 sandbox-eval/imap_smoke_test.py
"""
from __future__ import annotations

import argparse
import email.message
import imaplib
import ssl
import sys
import time
from datetime import datetime, timezone

QUARANTINE = "PhishGuard-Quarantine"


def make_message(subject: str) -> bytes:
    msg = email.message.EmailMessage()
    msg["From"] = "Security Test <test@corp-finance.com>"
    msg["To"] = "agent@example.com"
    msg["Subject"] = subject
    msg["Date"] = datetime.now(timezone.utc).strftime("%a, %d %b %Y %H:%M:%S +0000")
    msg["Message-ID"] = f"<{time.time_ns()}@phishguard.local>"
    msg.set_content("PhishGuard sandbox smoke test message.")
    return msg.as_bytes()


def connect(host: str, port: int, user: str, password: str) -> imaplib.IMAP4:
    client = imaplib.IMAP4(host, port, timeout=10)
    # 本地自签证书，冒烟测试不校验证书；生产环境必须校验证书
    client.starttls(ssl_context=ssl._create_unverified_context())
    typ, data = client.login(user, password)
    if typ != "OK":
        raise RuntimeError(f"LOGIN failed: {typ} {data}")
    return client


def uid_of_latest(client: imaplib.IMAP4) -> str:
    typ, data = client.uid("SEARCH", None, "ALL")
    if typ != "OK":
        raise RuntimeError(f"UID SEARCH failed: {typ} {data}")
    uids = (data[0] or b"").split()
    if not uids:
        raise RuntimeError("INBOX is empty after APPEND")
    return uids[-1].decode()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=31143)
    parser.add_argument("--user", default="agent")
    parser.add_argument("--password", default="testpass")
    parser.add_argument("--imaps-port", type=int, default=31993, help="IMAPS 端口；设为 0 可跳过该检查")
    args = parser.parse_args()

    checks: list[tuple[str, bool, str]] = []

    def record(name: str, ok: bool, detail: str = "") -> None:
        checks.append((name, ok, detail))
        print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f" — {detail}" if detail else ""))

    client = connect(args.host, args.port, args.user, args.password)
    typ, caps = client.capability()
    cap_text = " ".join(c.decode() if isinstance(c, bytes) else str(c) for c in caps)
    record("IMAP 连接 + STARTTLS + LOGIN", True, f"capabilities: {cap_text[:160]}")

    # IMAPS（TLS 直接连接）检查
    if args.imaps_port:
        try:
            tls_client = imaplib.IMAP4_SSL(
                args.host, args.imaps_port, ssl_context=ssl._create_unverified_context(), timeout=10
            )
            typ, data = tls_client.login(args.user, args.password)
            tls_caps = tls_client.capability()
            tls_client.logout()
            record("IMAPS 直连登录（本地自签证书端口 31993）", typ == "OK", str(data))
        except Exception as exc:
            record("IMAPS 直连登录（本地自签证书端口 31993）", False, repr(exc))

    # RFC 2971 ID 命令
    try:
        typ, data = client.xatom("ID", '("name" "PhishGuard" "version" "0.1.0")')
        record("ID 命令（RFC 2971，兼容 163 登录要求）", typ == "OK", str(data))
    except Exception as exc:
        record("ID 命令（RFC 2971，兼容 163 登录要求）", False, repr(exc))
        client.logout()
        return 1

    # 创建隔离夹
    typ, data = client.create(QUARANTINE)
    record("CREATE 隔离文件夹 PhishGuard-Quarantine", typ == "OK" or b"already exists" in str(data).lower(), str(data))

    # 准备一封测试邮件
    client.select("INBOX")
    typ, data = client.append("INBOX", "", None, make_message("PhishGuard smoke test 1"))
    if typ != "OK":
        record("APPEND 测试邮件", False, str(data))
        client.logout()
        return 1
    uid1 = uid_of_latest(client)
    record("APPEND 测试邮件到 INBOX", True, f"UID={uid1}")

    # EXAMINE 只读 + BODY.PEEK[]
    typ, data = client.select("INBOX", readonly=True)
    typ, fetch_data = client.uid("FETCH", uid1, "(BODY.PEEK[] FLAGS)")
    header_ok = typ == "OK" and any(isinstance(x, bytes) and b"PhishGuard smoke test 1" in x for part in fetch_data if part for x in ([part] if isinstance(part, bytes) else [p for p in part if isinstance(p, bytes)]))
    typ2, flags_data = client.uid("FETCH", uid1, "(FLAGS)")
    flags_text = str(flags_data)
    peeking_ok = header_ok and "\\Seen" not in flags_text
    record("EXAMINE 只读 + UID FETCH BODY.PEEK[] 不标记 \\Seen", peeking_ok, f"flags={flags_text}")

    # IDLE 推送测试：先挂起 IDLE，再用另一个连接 APPEND 新邮件，检查 EXISTS
    idle_ok = False
    idle_detail = ""
    try:
        client.select("INBOX")
        tag = client._new_tag()
        client.send(tag + b" IDLE\r\n")
        first = client.readline()
        if not first.startswith(b"+"):
            raise RuntimeError(f"IDLE 未进入等待: {first!r}")
        pusher = connect(args.host, args.port, args.user, args.password)
        pusher.append("INBOX", "", None, make_message("PhishGuard smoke test idle push"))
        pusher.logout()
        deadline = time.time() + 5
        exists_seen = False
        while time.time() < deadline:
            line = client.readline()
            if not line:
                break
            if b"EXISTS" in line or b"RECENT" in line:
                exists_seen = True
                break
        client.send(b"DONE\r\n")
        while True:
            line = client.readline()
            if not line or line.startswith(tag):
                break
        idle_ok = exists_seen
        idle_detail = "收到新邮件 EXISTS 推送" if exists_seen else "5 秒内未收到 EXISTS"
    except Exception as exc:
        idle_ok = False
        idle_detail = repr(exc)
    record("IDLE 长连接接收新邮件推送", idle_ok, idle_detail)

    # MOVE 到隔离夹
    client.select("INBOX")
    uid_move = uid_of_latest(client)
    move_ok = False
    move_detail = ""
    try:
        typ, data = client.uid("MOVE", uid_move, QUARANTINE)
        move_ok = typ == "OK"
        move_detail = str(data)
        if move_ok:
            typ_in, data_in = client.uid("SEARCH", None, "ALL")
            in_uids = (data_in[0] or b"").split()
            move_ok = uid_move.encode() not in in_uids
            typ_q, data_q = client.select(QUARANTINE)
            typ_s, data_s = client.uid("SEARCH", None, "ALL")
            move_ok = move_ok and bool((data_s[0] or b"").split())
    except Exception as exc:
        move_detail = repr(exc)
    record("UID MOVE 移入隔离夹（可恢复）", move_ok, move_detail)

    # UID EXPUNGE（UIDPLUS）
    client.select("INBOX")
    client.append("INBOX", "", None, make_message("PhishGuard smoke test expunge"))
    uid_exp = uid_of_latest(client)
    exp_ok = False
    exp_detail = ""
    try:
        typ, data = client.uid("STORE", uid_exp, "+FLAGS", "(\\Deleted)")
        typ2, data2 = client.uid("EXPUNGE", uid_exp)
        exp_ok = typ == "OK" and typ2 == "OK"
        typ_s, data_s = client.uid("SEARCH", None, "ALL")
        exp_ok = exp_ok and uid_exp.encode() not in (data_s[0] or b"").split()
        exp_detail = f"STORE={data} EXPUNGE={data2}"
    except Exception as exc:
        exp_detail = repr(exc)
    record("UID STORE \\Deleted + UID EXPUNGE（UIDPLUS）", exp_ok, exp_detail)

    try:
        client.logout()
    except Exception:
        pass

    failed = [name for name, ok, _ in checks if not ok]
    print(f"\n合计 {len(checks) - len(failed)}/{len(checks)} 项通过")
    if failed:
        print("失败项：" + "；".join(failed))
        return 1
    print("Dovecot 本地沙箱 IMAP 连通性与关键命令测试全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
