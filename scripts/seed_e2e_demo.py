#!/usr/bin/env python3
"""CI / E2E 演示数据注入：走一遍真实演示流程，让干净 seed 的库里出现同源钓鱼战役。

步骤：admin 登录 → 签发设备 Token → phishguard import → sync-rules → deliver → daily。

用法：
    E2E_ADMIN_PASSWORD=... python scripts/seed_e2e_demo.py [--base-url http://127.0.0.1:8000] [--db /tmp/pg-e2e-client.db]

只用于 CI/E2E 和本地彩排；不会动生产库（--db 是客户端本地库，服务端库由 server 的 PHISHGUARD_DB 决定）。
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _post(url: str, body: dict, token: str | None = None) -> dict:
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST")
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main() -> int:
    ap = argparse.ArgumentParser(description="Seed demo alerts for E2E (admin → token → import/deliver/daily)")
    ap.add_argument("--base-url", default=os.environ.get("E2E_BASE_URL", "http://127.0.0.1:8000"))
    ap.add_argument("--db", default="/tmp/pg-e2e-client.db", help="客户端本地 SQLite（可随意删除）")
    ap.add_argument("--dataset", default=str(ROOT / "sandbox-eval" / "dataset" / "malicious"))
    args = ap.parse_args()

    pw = os.environ.get("E2E_ADMIN_PASSWORD")
    if not pw:
        print("[seed] 需要环境变量 E2E_ADMIN_PASSWORD", file=sys.stderr)
        return 2

    base = args.base_url.rstrip("/")
    login = _post(f"{base}/api/v1/auth/login", {"username": "admin", "password": pw})
    jwt = login["access_token"]

    tok = _post(f"{base}/api/v1/tokens", {"label": "演示终端"}, jwt)
    cid, token = tok["client_id"], tok["token"]

    local_cli = ROOT / ".venv" / "bin" / "phishguard"
    if local_cli.exists():
        cmd = [str(local_cli)]
    else:
        found = shutil.which("phishguard")
        if not found:
            print("[seed] 找不到 phishguard CLI（pip install -e ./client-agent？）", file=sys.stderr)
            return 2
        cmd = [found]

    db = Path(args.db)
    if db.exists():
        db.unlink()
    base_cmd = cmd + ["--db", str(db)]

    def run(*argv: str) -> None:
        # Token 用 --token=<值> 形式：值以 '-' 开头时，空格分隔会被 argparse 当选项
        print("[seed] $ phishguard", " ".join(argv).replace(token, "***"))
        subprocess.run(base_cmd + list(argv), check=True)

    run("import", args.dataset, f"--client-id={cid}")
    run("sync-rules", f"--server={base}", f"--token={token}")
    run("deliver", f"--server={base}", f"--token={token}")
    run("daily", f"--server={base}", f"--token={token}", f"--client-id={cid}")

    print(f"[seed] done: client_id={cid}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
