"""交互面板（无参数运行 `phishguard` 时进入）。

设计要点：
- 只在 TTY 下进入；脚本 / 管道 / `phishguard | head` 时由 cli 打印 usage 直接退出，
  绝不会因为等输入而挂住。
- 只依赖标准库（不引入 rich / curses），保证 CI 与最小环境一致。
- 所有动作都通过注入的回调完成，便于测试（见 tests/test_cli.py）。
"""
from __future__ import annotations

import shutil
import sys
from typing import Callable

BANNER = "PhishGuard 本地客户端 · 交互面板"

MENU = [
    ("1", "扫描", "扫描单封 .eml 并输出评分摘要（不落库）"),
    ("2", "导入", "把 .eml 文件/目录导入本地待报队列"),
    ("3", "待报", "查看并补报本地 QUEUED 脱敏告警"),
    ("4", "规则", "同步规则版本（条件拉取 304/200）"),
    ("5", "诊断", "doctor：配置 / DB / 服务端 / Token / 规则 / 队列"),
    ("6", "帮助", "打印命令速查表"),
]

COMMAND_TABLE = [
    ("scan <文件.eml>", "扫描单封 .eml，只输出评分摘要，不写库"),
    ("import <路径...>", "导入 .eml 文件或目录到本地队列（--recursive 递归）"),
    ("lookup <定位号>", "按 PG-XXXX-YYYYMMDD-NNNN 反查本地证据链"),
    ("sync-rules", "条件拉取规则包（If-None-Match → 304 不变更）"),
    ("deliver", "补报本地 QUEUED 脱敏告警"),
    ("daily", "上报本地每日扫描计数（仅数字）"),
    ("init", "交互向导写 ~/.phishguard/config.json"),
    ("doctor", "体检：配置 / DB / 服务端 / Token / 规则 / 队列"),
    ("?", "显示本帮助表（也可直接输入命令）"),
    ("q", "退出面板"),
]


def _term_width(default: int = 78) -> int:
    try:
        return min(max(shutil.get_terminal_size((default, 24)).columns, 60), 100)
    except OSError:
        return default


def render_status(status: dict) -> str:
    """状态条：server / 规则版本 / 待报队列 / DB 路径。"""
    lines = [
        "─" * _term_width(),
        f" {BANNER}",
        "─" * _term_width(),
        f" 服务端    : {status.get('server') or '未配置（先跑 phishguard init）'}",
        f" 规则版本  : {status.get('rules_version') or '未知'}",
        f" 待报队列  : {status.get('queued')} 封",
        f" 本地 DB   : {status.get('db')}",
        "─" * _term_width(),
    ]
    return "\n".join(lines)


def render_menu() -> str:
    rows = [f"  {key}. {name:<4} {desc}" for key, name, desc in MENU]
    return "\n".join(rows)


def render_help() -> str:
    width = max(len(cmd) for cmd, _ in COMMAND_TABLE) + 2
    rows = [f"  {cmd:<{width}} {desc}" for cmd, desc in COMMAND_TABLE]
    return "\n".join(["命令速查："] + rows + [
        "",
        "提示：直接输入命令也可以（例如 `doctor`、`scan a.eml`）；输入 `q` 退出面板。",
    ])


def _ask(prompt: str) -> str:
    return input(prompt).strip()


def run_panel(
    *,
    status_provider: Callable[[], dict],
    actions: dict[str, Callable[[], int | None]],
    help_topics: dict[str, str] | None = None,
    out=None,
    ask: Callable[[str], str] = _ask,
) -> int:
    """进入交互面板。返回退出码（0 正常退出）。

    actions: {"1": callable, ..., "5": callable}；"6" / "?" / "help" / "ls" 固定为帮助。
    """
    out = out or sys.stdout
    topics = help_topics or {}

    def emit(text: str = "") -> None:
        print(text, file=out)

    emit(render_status(status_provider()))
    emit(render_menu())
    while True:
        try:
            choice = ask("\nphishguard> ")
        except (EOFError, KeyboardInterrupt):
            emit("\n已退出面板。")
            return 0
        if not choice:
            continue
        key = choice.strip()
        low = key.lower()
        if low in ("q", "quit", "exit"):
            emit("已退出面板。")
            return 0
        if low in ("?", "help", "ls", "6", "h"):
            emit(render_help())
            continue
        if low in ("clear", "cls"):
            emit("\033[2J\033[H" + render_status(status_provider()))
            continue
        head, _, rest = key.partition(" ")
        if low in topics:
            emit(topics[low])
            continue
        picked = actions.get(key) or actions.get(low) or (actions.get(head) if rest or head in actions else None)
        if picked is None:
            emit(f"没有这个选项：{key!r}。输入 `?` 看命令表，`q` 退出。")
            continue
        try:
            rc = picked()
            if isinstance(rc, int) and rc not in (0, None):
                emit(f"（命令返回 {rc}）")
        except KeyboardInterrupt:
            emit("\n已中断当前操作。")
        except Exception as exc:  # noqa: BLE001 面板不该因为单个动作崩掉
            emit(f"执行失败：{type(exc).__name__}: {exc}")
        emit("")
        emit(render_status(status_provider()))
        emit(render_menu())
