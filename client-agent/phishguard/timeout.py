"""单封解析与检测的独立子进程硬超时（10 秒）。"""
from __future__ import annotations

import multiprocessing as mp
import time
from pathlib import Path
from typing import Any

DEFAULT_TIMEOUT = 10.0


class HardTimeoutError(TimeoutError):
    """解析/检测超过硬超时，已强制终止子进程。"""


def _worker(conn, raw: bytes, rules_path: str | None, kwargs: dict) -> None:  # pragma: no cover - child process
    try:
        from .rules_engine import load_rules
        from .pipeline import scan_bytes

        rules = load_rules(rules_path) if rules_path else load_rules()
        out = scan_bytes(raw, rules, **kwargs)
        conn.send(("ok", out))
    except Exception as exc:  # noqa: BLE001
        try:
            conn.send(("error", f"{type(exc).__name__}: {exc}"))
        except Exception:
            pass
    finally:
        try:
            conn.close()
        except Exception:
            pass


def scan_isolated(raw: bytes, *, rules_path: str | Path | None = None, timeout: float = DEFAULT_TIMEOUT, **kwargs):
    """在独立子进程中执行 scan_bytes；超时强制终止并抛出 HardTimeoutError。"""
    ctx = mp.get_context("spawn")
    parent, child = ctx.Pipe(duplex=False)
    proc = ctx.Process(target=_worker, args=(child, raw, str(rules_path) if rules_path else None, kwargs), daemon=True)
    proc.start()
    child.close()
    deadline = time.monotonic() + timeout
    result: Any = None
    got = False
    eof = False
    try:
        if parent.poll(max(0.0, deadline - time.monotonic())):
            try:
                result = parent.recv()
                got = True
            except EOFError:  # 子进程直接崩溃、没发任何消息
                eof = True
        proc.join(max(0.0, deadline - time.monotonic()))
        if not got and not eof and parent.poll(0.05):
            try:
                result = parent.recv()
                got = True
            except EOFError:
                eof = True
    finally:
        if proc.is_alive():
            proc.terminate()
            proc.join(1.0)
        if proc.is_alive():
            proc.kill()
            proc.join(1.0)
        parent.close()
    if not got:
        if eof and proc.exitcode not in (0, None):
            raise RuntimeError(f"扫描子进程异常退出（exitcode={proc.exitcode}）")
        raise HardTimeoutError(f"单封解析与检测超过 {timeout:g} 秒硬超时")
    status, payload = result
    if status == "error":
        raise RuntimeError(payload)
    return payload
