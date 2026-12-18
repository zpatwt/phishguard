"""CLI 行为测试：配置兜底、init、doctor、版本、帮助、错误文案、面板（AC-C1–C4）。"""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from phishguard import cli, config as cfgmod, doctor as doctormod, tui

REPO_ROOT = Path(__file__).resolve().parents[2]
CLIENT_ROOT = REPO_ROOT / "client-agent"


@pytest.fixture()
def cfg_home(tmp_path, monkeypatch):
    """把配置文件指到临时目录，避免污染真实 ~/.phishguard。"""
    path = tmp_path / "config.json"
    monkeypatch.setenv("PHISHGUARD_CONFIG", str(path))
    return path


def _write_cfg(path: Path, **kw) -> None:
    cfgmod.save_config(kw, path)


# --------------------------- 配置读写与兜底 ---------------------------
def test_config_roundtrip_and_permission(cfg_home):
    path = cfgmod.save_config(
        {"server_url": "http://127.0.0.1:8000/", "client_id": "pg-dev-aaaaaaaa",
         "token": "t-123", "db": "/tmp/x.sqlite3"}, cfg_home)
    assert path == cfg_home
    assert cfgmod.load_config(cfg_home)["client_id"] == "pg-dev-aaaaaaaa"
    if os.name == "posix":
        assert stat.S_IMODE(cfg_home.stat().st_mode) == 0o600


def test_config_fallback_for_db_server_token(cfg_home, chunk_sample_bytes=None):
    _write_cfg(cfg_home, server_url="http://127.0.0.1:8000", client_id="pg-dev-aaaaaaaa",
               token="tok", db="/tmp/cfg.sqlite3")
    assert cfgmod.resolve_db(None) == "/tmp/cfg.sqlite3"
    assert cfgmod.resolve_server(None) == "http://127.0.0.1:8000"
    assert cfgmod.resolve_token(None) == "tok"
    assert cfgmod.resolve_client_id(None) == "pg-dev-aaaaaaaa"
    # 显式参数优先于配置文件
    assert cfgmod.resolve_db("/tmp/other.sqlite3") == "/tmp/other.sqlite3"


def test_env_overrides_config(cfg_home, monkeypatch):
    _write_cfg(cfg_home, db="/tmp/cfg.sqlite3")
    monkeypatch.setenv("PHISHGUARD_DB", "/tmp/env.sqlite3")
    assert cfgmod.resolve_db(None) == "/tmp/env.sqlite3"
    assert cfgmod.resolve_db("/tmp/explicit.sqlite3") == "/tmp/explicit.sqlite3"


def test_load_config_missing_or_broken_returns_empty(cfg_home):
    assert cfgmod.load_config(cfg_home) == {}
    cfg_home.write_text("{ not json", encoding="utf-8")
    assert cfgmod.load_config(cfg_home) == {}


# --------------------------- init ---------------------------
def test_init_non_interactive_writes_config(cfg_home, capsys):
    rc = cli.main(["init", "--server", "http://127.0.0.1:8000",
                   "--client-id", "pg-dev-bbbbbbbb", "--token", "tok-x",
                   "--db", "/tmp/init.sqlite3"])
    assert rc == 0
    data = json.loads(cfg_home.read_text(encoding="utf-8"))
    assert data["server_url"] == "http://127.0.0.1:8000"
    assert data["client_id"] == "pg-dev-bbbbbbbb"
    assert data["token"] == "tok-x"
    assert data["db"] == "/tmp/init.sqlite3"
    out = capsys.readouterr().out
    assert "已写入配置" in out and "600" in out


def test_init_without_terminal_and_no_flags_is_human_error(cfg_home, capsys, monkeypatch):
    """非 TTY 且没给 flag：给出人话用法提示，退出码非 0（不挂住等输入）。"""
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    rc = cli.main(["init"])
    assert rc == 2
    err = capsys.readouterr().err
    assert "不是交互终端" in err and "--server" in err


def test_init_wizard_uses_prompts(cfg_home, monkeypatch, capsys):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    answers = iter(["http://127.0.0.1:9999", "pg-dev-cccccccc", "tok-y", "/tmp/wiz.sqlite3"])
    monkeypatch.setattr("builtins.input", lambda *_: next(answers))
    rc = cli.main(["init"])
    assert rc == 0
    data = json.loads(cfg_home.read_text(encoding="utf-8"))
    assert data == {"server_url": "http://127.0.0.1:9999", "client_id": "pg-dev-cccccccc",
                    "token": "tok-y", "db": "/tmp/wiz.sqlite3"}


# --------------------------- doctor ---------------------------
def test_doctor_all_pass_exit_zero(cfg_home, tmp_path, monkeypatch, capsys):
    db = tmp_path / "ok.sqlite3"
    from phishguard.store import LocalStore

    store = LocalStore(db)
    store.close()
    _write_cfg(cfg_home, server_url="http://127.0.0.1:8000", client_id="pg-dev-aaaaaaaa",
               token="tok", db=str(db))
    monkeypatch.setattr(doctormod, "check_server", lambda *a, **k: doctormod.Check("服务端", doctormod.PASS, "可达"))
    monkeypatch.setattr(doctormod, "check_token",
                        lambda *a, **k: (doctormod.Check("Token", doctormod.PASS, "有效"), {"version": "v1.0.0"}))
    rc = cli.main(["doctor"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "全部通过" in out and "[PASS]" in out


def test_doctor_reports_failures_with_exit_one(cfg_home, tmp_path, monkeypatch, capsys):
    _write_cfg(cfg_home, server_url="http://127.0.0.1:8000", client_id="pg-dev-aaaaaaaa",
               token="tok", db=str(tmp_path / "missing.sqlite3"))
    monkeypatch.setattr(doctormod, "check_server", lambda *a, **k: doctormod.Check("服务端", doctormod.FAIL, "连不上"))
    monkeypatch.setattr(doctormod, "check_token",
                        lambda *a, **k: (doctormod.Check("Token", doctormod.FAIL, "被拒绝"), None))
    rc = cli.main(["doctor"])
    assert rc == 1
    out = capsys.readouterr().out
    assert "连不上" in out and "有 2 项失败" in out


def test_doctor_without_config_file_reports_it(cfg_home, capsys):
    rc = cli.main(["doctor", "--server", "http://127.0.0.1:1"])
    assert rc == 1
    out = capsys.readouterr().out
    assert "找不到配置文件" in out


def test_doctor_json_output_shape(cfg_home, tmp_path, monkeypatch, capsys):
    _write_cfg(cfg_home, server_url="http://127.0.0.1:8000", client_id="pg-dev-aaaaaaaa",
               token="tok", db=str(tmp_path / "db.sqlite3"))
    monkeypatch.setattr(doctormod, "check_server", lambda *a, **k: doctormod.Check("服务端", doctormod.PASS, "可达"))
    monkeypatch.setattr(doctormod, "check_token",
                        lambda *a, **k: (doctormod.Check("Token", doctormod.PASS, "有效"), {"version": "v1.0.0"}))
    rc = cli.main(["doctor", "--json"])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["ok"] is True
    assert {c["name"] for c in data["checks"]} >= {"配置", "本地库", "服务端", "Token", "规则版本", "待报队列"}


# --------------------------- 规范：版本 / 帮助 / 错误 ---------------------------
def test_version_flag(capsys):
    with pytest.raises(SystemExit) as ei:
        cli.main(["--version"])
    assert ei.value.code == 0
    assert f"phishguard {cli.VERSION}" in capsys.readouterr().out


@pytest.mark.parametrize("sub", ["init", "run", "doctor", "scan", "import", "imap", "lookup", "sync-rules", "deliver", "daily"])
def test_every_subcommand_help_has_examples(sub, capsys):
    with pytest.raises(SystemExit) as ei:
        cli.main([sub, "--help"])
    assert ei.value.code == 0
    out = capsys.readouterr().out
    assert "示例" in out, f"{sub} --help 缺少 examples"
    assert f"phishguard {sub}" in out


def test_scan_missing_file_is_human_error(capsys, tmp_path, cfg_home):
    rc = cli.main(["scan", str(tmp_path / "nope.eml")])
    assert rc == 2
    err = capsys.readouterr().err
    assert "文件不存在" in err and "Traceback" not in err


def test_scan_directory_gives_actionable_error(capsys, tmp_path, cfg_home):
    rc = cli.main(["scan", str(tmp_path)])
    assert rc == 2
    assert "import" in capsys.readouterr().err


def test_sync_rules_without_server_is_human_error(capsys, cfg_home):
    rc = cli.main(["sync-rules"])
    assert rc == 2
    err = capsys.readouterr().err
    assert "缺少服务端地址" in err and "phishguard init" in err


def test_deliver_without_token_is_human_error(capsys, cfg_home):
    rc = cli.main(["deliver", "--server", "http://127.0.0.1:8000"])
    assert rc == 2
    assert "缺少Token" in capsys.readouterr().err


def test_lookup_unknown_case_id_exits_one(capsys, tmp_path, cfg_home):
    rc = cli.main(["lookup", "PG-XXXX-20260101-0001", "--db", str(tmp_path / "q.sqlite3")])
    assert rc == 1
    assert "未找到本机定位号" in capsys.readouterr().err


# --------------------------- 面板（AC-C1） ---------------------------
def test_panel_renders_status_and_menu_and_quits(monkeypatch):
    out_lines: list[str] = []
    answers = iter(["?", "6", "5", "q"])
    rc = tui.run_panel(
        status_provider=lambda: {"server": "http://127.0.0.1:8000", "rules_version": "v1.0.0",
                                 "queued": 2, "db": "/tmp/demo.sqlite3"},
        actions={"5": lambda: 0},
        out=type("O", (), {"write": lambda self, s: out_lines.append(s),
                           "flush": lambda self: None})(),
        ask=lambda prompt: next(answers),
    )
    text = "".join(out_lines)
    assert rc == 0
    assert "服务端" in text and "待报队列" in text and "本地 DB" in text
    assert "1. 一键跑" in text and "4. 帮助" in text
    assert "命令速查" in text
    assert "已退出面板" in text


def test_panel_accepts_help_aliases_and_unknown_input():
    out_lines: list[str] = []
    answers = iter(["help", "ls", "zzz", "q"])
    tui.run_panel(
        status_provider=lambda: {"server": None, "rules_version": None, "queued": 0, "db": "/tmp/db"},
        actions={},
        out=type("O", (), {"write": lambda self, s: out_lines.append(s), "flush": lambda self: None})(),
        ask=lambda prompt: next(answers),
    )
    text = "".join(out_lines)
    assert text.count("命令速查：") == 2
    assert "没有这个选项" in text


def test_non_tty_no_args_prints_usage_and_does_not_hang():
    """管道 / 脚本下运行 `phishguard`（无参数）：打印 usage 后立即退出，绝不卡住。"""
    proc = subprocess.run(
        [sys.executable, "-c",
         "import sys; from phishguard.cli import main; sys.exit(main([]))"],
        cwd=str(CLIENT_ROOT), capture_output=True, text=True, timeout=20,
        stdin=subprocess.DEVNULL,
    )
    assert proc.returncode == 0
    assert "usage: phishguard" in proc.stdout
    assert "1. 扫描" not in proc.stdout  # 没有进面板


def test_panel_status_reads_queued_count_from_db(tmp_path, cfg_home):
    from phishguard.store import LocalStore

    db = tmp_path / "panel.sqlite3"
    manifest = json.loads((REPO_ROOT / "sandbox-eval" / "dataset" / "manifest.json").read_text(encoding="utf-8"))
    sample = next(s for s in manifest["samples"] if s["id"] == "M-15")
    store = LocalStore(db)
    store.process_file(REPO_ROOT / "sandbox-eval" / "dataset" / sample["file"])
    store.close()
    status = cli._status(str(db))
    assert status["queued"] == 1
    assert status["db"] == str(db)


# --------------------------- 简化流程（run / 粘贴绑定 / 默认递归） ---------------------------
def test_parse_binding_block():
    got = cli._parse_binding_block("client_id=pg-dev-1234abcd\ntoken=abc-DEF_123")
    assert got == {"client_id": "pg-dev-1234abcd", "token": "abc-DEF_123"}
    assert cli._parse_binding_block("hello world") == {}


def test_init_wizard_pastes_binding_block(cfg_home, monkeypatch, capsys):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    answers = iter(["", "client_id=pg-dev-dddddddd\ntoken=tok-z", "", ""])
    monkeypatch.setattr("builtins.input", lambda *_: next(answers))
    rc = cli.main(["init"])
    assert rc == 0
    data = json.loads(cfg_home.read_text(encoding="utf-8"))
    assert data["client_id"] == "pg-dev-dddddddd" and data["token"] == "tok-z"


def test_import_directory_is_recursive_by_default(tmp_path, cfg_home):
    from phishguard.store import LocalStore

    sub = tmp_path / "inbox" / "nested"
    sub.mkdir(parents=True)
    manifest = json.loads((REPO_ROOT / "sandbox-eval" / "dataset" / "manifest.json").read_text(encoding="utf-8"))
    sample = next(s for s in manifest["samples"] if s["id"] == "M-15")
    import shutil
    shutil.copy(REPO_ROOT / "sandbox-eval" / "dataset" / sample["file"], sub / "m15.eml")
    db = tmp_path / "rec.sqlite3"
    rc = cli.main(["import", str(tmp_path / "inbox"), "--db", str(db)])
    assert rc == 0
    store = LocalStore(db)
    rows = store.conn.execute("SELECT COUNT(*) AS n FROM mail_queue").fetchone()
    store.close()
    assert rows["n"] == 1


def test_run_one_shot_calls_all_steps(monkeypatch, cfg_home, tmp_path, capsys):
    _write_cfg(cfg_home, server_url="http://127.0.0.1:8000", client_id="pg-dev-aaaaaaaa",
               token="tok", db=str(tmp_path / "run.sqlite3"))
    monkeypatch.setattr(cli, "_sync_rules_core", lambda *a, **k: {"result": "updated", "version": "v1.0.0"})
    monkeypatch.setattr(cli, "_deliver_core", lambda *a, **k: {"queued_total": 0, "reported": 0})
    monkeypatch.setattr(cli, "_daily_core", lambda *a, **k: {"result": "no_counts"})
    rc = cli.main(["run"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "规则" in out and "上报" in out and "日计数" in out


def test_global_db_flag_before_subcommand_is_honored(tmp_path, cfg_home):
    """`phishguard --db X <子命令>`：子命令的 --db 默认值不得覆盖全局 --db。"""
    manifest = json.loads((REPO_ROOT / "sandbox-eval" / "dataset" / "manifest.json").read_text(encoding="utf-8"))
    sample = next(s for s in manifest["samples"] if s["id"] == "M-15")
    db = tmp_path / "global-db.sqlite3"
    rc = cli.main(["--db", str(db), "import", str(REPO_ROOT / "sandbox-eval" / "dataset" / sample["file"])])
    assert rc == 0
    assert db.exists()
