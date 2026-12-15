#!/usr/bin/env python3
"""把评测集样本投递到本地 Dovecot 沙箱或指定邮箱。

模式：
  imap-append（默认）：通过 IMAP APPEND 写入 INBOX（需先启动 Docker 沙箱）
  smtp：通过 SMTP 投递（可选；需要提供 SMTP 主机与端口）

用法：
    docker compose -f sandbox-eval/docker-compose.yml up -d
    python3 sandbox-eval/generate_dataset.py
    python3 sandbox-eval/deliver_dataset.py --category malicious
    python3 sandbox-eval/deliver_dataset.py --dry-run
"""
from __future__ import annotations

import argparse
import imaplib
import json
import smtplib
import ssl
import time
from email import message_from_bytes
from email.utils import parseaddr
from pathlib import Path

BASE = Path(__file__).resolve().parent
DATASET = BASE / "dataset"


def load_manifest() -> dict:
    return json.loads((DATASET / "manifest.json").read_text(encoding="utf-8"))


def select_samples(manifest: dict, category: str, include_oversize: bool) -> list[dict]:
    samples = manifest["samples"]
    if category != "all":
        samples = [s for s in samples if s["category"] == category]
    if not include_oversize:
        samples = [s for s in samples if not s["id"].startswith("X-01")]
    return samples


def append_imap(args, samples: list[dict]) -> int:
    context = ssl._create_unverified_context()
    client = imaplib.IMAP4(args.host, args.port, timeout=30)
    if args.starttls:
        client.starttls(ssl_context=context)
    typ, data = client.login(args.user, args.password)
    if typ != "OK":
        raise RuntimeError(f"LOGIN failed: {typ} {data}")
    sent = 0
    for sample in samples:
        path = DATASET / sample["file"]
        if not path.exists():
            print(f"[SKIP] 文件不存在：{path}")
            continue
        raw = path.read_bytes()
        typ, resp = client.append("INBOX", "", imaplib.Time2Internaldate(time.time()), raw)
        if typ != "OK":
            raise RuntimeError(f"APPEND failed for {sample['id']}: {resp}")
        sent += 1
        print(f"[APPEND] {sample['id']} ({len(raw)} bytes) → {args.folder or 'INBOX'}")
        if args.sleep > 0:
            time.sleep(args.sleep)
    client.logout()
    return sent


def send_smtp(args, samples: list[dict]) -> int:
    sent = 0
    context = ssl.create_default_context()
    if args.smtp_ssl:
        server = smtplib.SMTP_SSL(args.smtp_host, args.smtp_port, timeout=30, context=context)
    else:
        server = smtplib.SMTP(args.smtp_host, args.smtp_port, timeout=30)
        server.ehlo()
    try:
        for sample in samples:
            path = DATASET / sample["file"]
            if not path.exists():
                print(f"[SKIP] 文件不存在：{path}")
                continue
            raw = path.read_bytes()
            msg = message_from_bytes(raw)
            to_addr = parseaddr(msg.get("To", ""))[1] or args.user
            from_addr = parseaddr(msg.get("From", ""))[1] or args.user
            server.sendmail(from_addr, [to_addr], raw)
            sent += 1
            print(f"[SMTP] {sample['id']} ({len(raw)} bytes) → {to_addr}")
            if args.sleep > 0:
                time.sleep(args.sleep)
    finally:
        server.quit()
    return sent


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["imap-append", "smtp"], default="imap-append")
    ap.add_argument("--category", choices=["malicious", "normal", "malformed", "all"], default="all")
    ap.add_argument("--include-oversize", action="store_true", help="包含 26MB 超大样本（X-01）")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=31143)
    ap.add_argument("--starttls", type=bool, default=True)
    ap.add_argument("--user", default="agent")
    ap.add_argument("--password", default="testpass")
    ap.add_argument("--folder", default="INBOX", help="仅用于日志展示；APPEND 固定写入 INBOX")
    ap.add_argument("--smtp-host", default="127.0.0.1")
    ap.add_argument("--smtp-port", type=int, default=1025)
    ap.add_argument("--smtp-ssl", action="store_true")
    ap.add_argument("--sleep", type=float, default=0.2)
    args = ap.parse_args()

    manifest = load_manifest()
    samples = select_samples(manifest, args.category, args.include_oversize)
    if args.dry_run:
        for s in samples:
            exists = (DATASET / s["file"]).exists()
            print(f"[DRY] {s['id']:5s} {s['category']:9s} {s['file']} exists={exists}")
        print(f"共 {len(samples)} 封（dry-run，未连接服务器）")
        return 0
    if args.mode == "imap-append":
        n = append_imap(args, samples)
    else:
        n = send_smtp(args, samples)
    print(f"投递完成：{n} 封，模式={args.mode}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
