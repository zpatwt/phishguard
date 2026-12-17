"""`phishguard doctor`：配置 / DB / 服务端可达 / Token 有效 / 规则版本 / 队列量体检。

每项都给「人话结论」：通过（PASS）/ 提醒（WARN）/ 失败（FAIL）。
有任意 FAIL 时退出码 1，全部通过（含 WARN）时退出码 0。
"""
from __future__ import annotations

import json
import sqlite3
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

PASS = "PASS"
WARN = "WARN"
FAIL = "FAIL"


@dataclass
class Check:
    name: str
    status: str
    detail: str

    def as_dict(self) -> dict:
        return {"name": self.name, "status": self.status, "detail": self.detail}


def check_config(cfg: dict, cfg_path: Path) -> Check:
    if not cfg_path.exists():
        return Check("配置", FAIL, f"找不到配置文件 {cfg_path}；先运行 `phishguard init`")
    if not cfg:
        return Check("配置", FAIL, f"配置文件 {cfg_path} 读不出内容（JSON 损坏？）")
    missing = [k for k in ("server_url", "client_id", "token") if not cfg.get(k)]
    if missing:
        return Check("配置", FAIL,
                     f"{cfg_path} 缺少 {', '.join(missing)}；运行 `phishguard init` 补全，或临时用 --server/--token")
    return Check("配置", PASS, f"{cfg_path} 已配置 server={cfg['server_url']} client_id={cfg['client_id']}")


def check_db(db_path: Path) -> Check:
    if not db_path.exists():
        return Check("本地库", WARN,
                     f"{db_path} 还不存在；首次 import 时会自动建库（当前队列按 0 计）")
    if not db_path.is_file():
        return Check("本地库", FAIL, f"{db_path} 不是文件；--db 应该指向一个 sqlite 文件")
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5)
    except sqlite3.Error as exc:
        return Check("本地库", FAIL, f"打不开 {db_path}：{exc}")
    try:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    except sqlite3.Error as exc:
        return Check("本地库", FAIL, f"{db_path} 不是可读的 sqlite 库：{exc}")
    finally:
        conn.close()
    if "mail_queue" not in tables:
        return Check("本地库", FAIL, f"{db_path} 里没有 mail_queue 表；库结构不对，请删除后重新 import")
    return Check("本地库", PASS, f"{db_path} 可读，表结构正常")


def check_server(server: str | None, timeout: float = 5.0) -> Check:
    """服务端可达性：探一个需要鉴权的 Agent 接口。

    服务端没有 /health 端点，所以用 /api/v1/rules/latest 判定：
    返回 200 / 401 / 403 都说明 HTTP 服务已经在跑；能连上但返回其他状态码则提醒。
    """
    if not server:
        return Check("服务端", FAIL, "没有配置 server_url；运行 `phishguard init`")
    url = server.rstrip("/") + "/api/v1/rules/latest"
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = resp.status
        if status == 200:
            return Check("服务端", PASS, f"{server} 可达（HTTP 200）")
        return Check("服务端", WARN, f"{server} 返回 HTTP {status}；确认服务端是否正常")
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            return Check("服务端", PASS, f"{server} 可达（需 Token 鉴权，HTTP {exc.code}）")
        return Check("服务端", WARN, f"{server} 可达但返回 HTTP {exc.code}；确认服务端版本")
    except (urllib.error.URLError, OSError) as exc:
        return Check("服务端", FAIL, f"连不上 {server}：{exc}")


def check_token(server: str | None, token: str | None, timeout: float = 5.0) -> tuple[Check, dict | None]:
    """拉一次规则包：既验 Token，也拿到规则版本。返回 (Check, 规则包或 None)。"""
    if not token:
        return Check("Token", FAIL, "没有配置 Token；运行 `phishguard init` 或加 --token"), None
    if not server:
        return Check("Token", FAIL, "没有配置 server_url，无法验证 Token"), None
    url = server.rstrip("/") + "/api/v1/rules/latest"
    req = urllib.request.Request(url, headers={"X-Agent-Token": token})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            pkg = json.loads(resp.read().decode("utf-8"))
        version = pkg.get("version") or "未知"
        return Check("Token", PASS, f"Token 有效（拉取规则包成功，版本 {version}）"), pkg
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            return Check("Token", FAIL, f"Token 被拒绝（HTTP {exc.code}）；可能已吊销或账号停用"), None
        if exc.code == 304:
            return Check("Token", PASS, "Token 有效（规则包未变更，HTTP 304）"), None
        return Check("Token", WARN, f"规则包接口返回 HTTP {exc.code}，Token 有效性无法确认"), None
    except (urllib.error.URLError, OSError) as exc:
        return Check("Token", FAIL, f"拉规则包失败，Token 无法验证：{exc}"), None
    except json.JSONDecodeError:
        return Check("Token", WARN, "规则包响应不是 JSON；确认服务端版本"), None


def check_rules_version(pkg: dict | None, db_path: Path) -> Check:
    local = None
    if db_path.exists():
        try:
            conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5)
            row = conn.execute("SELECT version FROM rule_cache WHERE id=1").fetchone()
            local = row[0] if row else None
            conn.close()
        except sqlite3.Error:
            local = None
    remote = pkg.get("version") if pkg else None
    if remote is None and local is None:
        return Check("规则版本", WARN, "服务端没给出版本、本地也还没缓存规则包（先 sync-rules）")
    if remote and local and remote != local:
        return Check("规则版本", WARN,
                     f"服务端 {remote} / 本地 {local}；版本不一致，建议运行 `phishguard sync-rules`")
    if remote:
        return Check("规则版本", PASS, f"{remote}（服务端最新）")
    return Check("规则版本", PASS, f"{local}（本地缓存）")


def check_queue(db_path: Path) -> Check:
    if not db_path.exists():
        return Check("待报队列", PASS, "本地库尚未创建，待报队列为 0 封")
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5)
        queued = conn.execute("SELECT COUNT(*) FROM mail_queue WHERE state='QUEUED'").fetchone()[0]
        failed = conn.execute("SELECT COUNT(*) FROM mail_queue WHERE state='FAILED'").fetchone()[0]
        conn.close()
    except sqlite3.Error as exc:
        return Check("待报队列", FAIL, f"查不了队列：{exc}")
    if queued:
        return Check("待报队列", WARN,
                     f"有 {queued} 封待报（QUEUED）尚未上报；运行 `phishguard deliver` 补报")
    return Check("待报队列", PASS, f"待报队列为 0 封（FAILED 隔离 {failed} 封）")


def run_doctor(*, cfg: dict, cfg_path: Path, db_path: Path, server: str | None,
               token: str | None) -> tuple[list[Check], int]:
    """执行全部体检项，返回 (检查项列表, 退出码)。"""
    checks: list[Check] = []
    checks.append(check_config(cfg, cfg_path))
    checks.append(check_db(db_path))
    checks.append(check_server(server))
    token_check, pkg = check_token(server, token)
    checks.append(token_check)
    checks.append(check_rules_version(pkg, db_path))
    checks.append(check_queue(db_path))
    failed = [c for c in checks if c.status == FAIL]
    return checks, (1 if failed else 0)
