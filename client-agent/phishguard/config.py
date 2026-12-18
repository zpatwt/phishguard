"""客户端配置：`~/.phishguard/config.json`（0600）读写与 CLI 取值兜底。

优先级：命令行显式参数 > 环境变量（PHISHGUARD_*） > 配置文件 > 默认值。
配置文件不存在时一切照旧（老用法 `--db/--server/--token` 显式传参仍然可用）。
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

DEFAULT_DB_PATH = Path.home() / ".phishguard" / "phishguard.sqlite3"
CONFIG_PATH = Path.home() / ".phishguard" / "config.json"

CONFIG_KEYS = (
    "server_url", "client_id", "token", "db",
    # 在线 IMAP 拉取（`phishguard imap`）：优先级同上，显式 > 环境变量 > 配置文件
    "imap_host", "imap_port", "imap_user", "imap_password", "imap_folder",
)
ENV_KEYS = {
    "server_url": "PHISHGUARD_SERVER_URL",
    "client_id": "PHISHGUARD_CLIENT_ID",
    "token": "PHISHGUARD_TOKEN",
    "db": "PHISHGUARD_DB",
    "imap_host": "PHISHGUARD_IMAP_HOST",
    "imap_port": "PHISHGUARD_IMAP_PORT",
    "imap_user": "PHISHGUARD_IMAP_USER",
    "imap_password": "PHISHGUARD_IMAP_PASSWORD",
    "imap_folder": "PHISHGUARD_IMAP_FOLDER",
}


def default_config_path() -> Path:
    override = os.environ.get("PHISHGUARD_CONFIG")
    return Path(override).expanduser() if override else CONFIG_PATH


def default_db_path() -> Path:
    return DEFAULT_DB_PATH


def load_config(path: str | Path | None = None) -> dict[str, Any]:
    """读取配置文件；不存在或损坏时返回空 dict（不抛异常，交由 doctor 报问题）。"""
    p = Path(path).expanduser() if path else default_config_path()
    if not p.exists():
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {k: data[k] for k in CONFIG_KEYS if data.get(k) not in (None, "")}


def save_config(data: dict[str, Any], path: str | Path | None = None) -> Path:
    """写配置文件（权限 0600），返回写入路径。"""
    p = Path(path).expanduser() if path else default_config_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    payload = {k: data[k] for k in CONFIG_KEYS if data.get(k) not in (None, "")}
    p.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    try:
        p.chmod(0o600)
    except OSError:
        pass
    return p


def resolve_value(name: str, explicit: Any = None, path: str | Path | None = None,
                  default: Any = None) -> Any:
    """按「显式参数 > 环境变量 > 配置文件 > 默认值」取一个配置项。"""
    if explicit not in (None, ""):
        return explicit
    env = os.environ.get(ENV_KEYS[name])
    if env:
        return env
    cfg = load_config(path)
    if cfg.get(name):
        return cfg[name]
    return default


def resolve_db(explicit: Any = None, path: str | Path | None = None) -> str:
    return str(resolve_value("db", explicit, path, default=str(default_db_path())))


def resolve_server(explicit: Any = None, path: str | Path | None = None) -> str | None:
    value = resolve_value("server_url", explicit, path)
    return str(value).rstrip("/") if value else None


def resolve_token(explicit: Any = None, path: str | Path | None = None) -> str | None:
    return resolve_value("token", explicit, path)


def resolve_client_id(explicit: Any = None, path: str | Path | None = None,
                      default: str | None = None) -> str | None:
    return resolve_value("client_id", explicit, path, default=default)


def config_is_complete(cfg: dict[str, Any]) -> bool:
    return all(cfg.get(k) for k in ("server_url", "client_id", "token"))


# --------------------------------------------------------------------------
# IMAP（`phishguard imap`）：显式参数 > PHISHGUARD_IMAP_* > config.json > 默认值
# --------------------------------------------------------------------------
def resolve_imap_host(explicit: Any = None, path: str | Path | None = None) -> str | None:
    """IMAP 主机名；缺省 None（由调用方报「缺少 IMAP 服务器」）。"""
    value = resolve_value("imap_host", explicit, path)
    return str(value).strip() if value else None


def resolve_imap_port(explicit: Any = None, path: str | Path | None = None,
                      default: int = 993) -> int:
    """IMAP 端口；环境变量/配置文件里是字符串，非数字时退回 default。"""
    value = resolve_value("imap_port", explicit, path, default=default)
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def resolve_imap_user(explicit: Any = None, path: str | Path | None = None) -> str | None:
    value = resolve_value("imap_user", explicit, path)
    return str(value).strip() if value else None


def resolve_imap_password(explicit: Any = None, path: str | Path | None = None) -> str | None:
    """邮箱授权码 / 应用专用密码（不是登录密码）。只在内存里用，不落库、不回显。"""
    value = resolve_value("imap_password", explicit, path)
    return str(value) if value else None


def resolve_imap_folder(explicit: Any = None, path: str | Path | None = None,
                        default: str = "INBOX") -> str:
    value = resolve_value("imap_folder", explicit, path, default=default)
    return str(value) if value else default