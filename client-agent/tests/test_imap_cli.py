"""在线 IMAP CLI 入口（`phishguard imap`）测试：只读拉取 → scan_bytes → 入本地库 + 水位。

全部用假 IMAP 客户端（monkeypatch `cli.ReadOnlyImap`），不依赖真实邮箱或 Docker 沙箱。
"""
from __future__ import annotations

import imaplib
import json
import sys
from pathlib import Path

import pytest

from phishguard import cli, config as cfgmod
from phishguard.store import LocalStore


@pytest.fixture()
def cfg_home(tmp_path, monkeypatch):
    """隔离 ~/.phishguard 配置与 IMAP 环境变量，避免串到本机真实配置。"""
    path = tmp_path / "config.json"
    monkeypatch.setenv("PHISHGUARD_CONFIG", str(path))
    for key in ("PHISHGUARD_IMAP_HOST", "PHISHGUARD_IMAP_PORT", "PHISHGUARD_IMAP_USER",
                "PHISHGUARD_IMAP_PASSWORD", "PHISHGUARD_IMAP_FOLDER"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False)
    return path


def install_fake(monkeypatch, *, uidvalidity=7, uids=(), messages=None, fetch_none=(),
                 fail_connect: Exception | None = None):
    """把 cli.ReadOnlyImap 换成记录调用的假实现，返回 state（calls / cfg）。"""
    state: dict = {"calls": [], "cfg": None}
    messages = messages or {}

    class FakeReadOnlyImap:
        def __init__(self, cfg):
            state["cfg"] = cfg

        def connect(self):
            state["calls"].append(("connect",))
            if fail_connect is not None:
                raise fail_connect
            return self

        def examine(self, folder="INBOX"):
            state["calls"].append(("examine", folder))
            return uidvalidity

        def search_uids(self, criterion="ALL"):
            state["calls"].append(("search_uids", criterion))
            return list(uids)

        def search_uids_after(self, last_uid):
            state["calls"].append(("search_uids_after", last_uid))
            return [u for u in uids if u > last_uid]

        def fetch_peek(self, uid):
            state["calls"].append(("fetch_peek", uid))
            if uid in fetch_none:
                return None
            return messages.get(uid)

        def close(self):
            state["calls"].append(("close",))

    monkeypatch.setattr(cli, "ReadOnlyImap", FakeReadOnlyImap)
    return state


def _run_imap(db: Path, *extra: str) -> int:
    return cli.main([
        "imap", "--host", "imap.example.com", "--ssl",
        "--user", "u@example.com", "--password", "app-password",
        "--db", str(db), *extra,
    ])


def _out(capsys) -> dict:
    return json.loads(capsys.readouterr().out)


# --------------------------- 一次拉取主链路 ---------------------------
def test_imap_one_shot_read_only_pull_scans_and_stores(tmp_path, cfg_home, monkeypatch, capsys,
                                                       sample_bytes):
    db = tmp_path / "imap.sqlite3"
    state = install_fake(
        monkeypatch, uidvalidity=7, uids=[11, 12, 13, 14],
        messages={
            11: sample_bytes("M-15"),   # HIGH → QUEUED
            12: sample_bytes("N-09"),   # LOW  → SCANNED
            13: sample_bytes("M-01"),   # MEDIUM → QUEUED
            14: sample_bytes("X-02"),   # 畸形 → FAILED
        },
    )
    rc = _run_imap(db)
    assert rc == 0
    out = _out(capsys)

    # 1) 只读协议路径：connect → EXAMINE → UID SEARCH ALL → BODY.PEEK[] → close
    calls = state["calls"]
    assert calls[0] == ("connect",)
    assert ("examine", "INBOX") in calls
    assert ("search_uids", "ALL") in calls
    assert calls[-1] == ("close",)
    fetched = [c[1] for c in calls if c[0] == "fetch_peek"]
    assert fetched == [11, 12, 13, 14]
    # 只用了 BODY.PEEK[] 的只读封装，没有任何改状态/移动动作
    assert all(c[0] in {"connect", "examine", "search_uids", "search_uids_after", "fetch_peek", "close"}
               for c in calls)

    # 2) 连接参数：--ssl → IMAPS 直连 993，不 STARTTLS
    cfg = state["cfg"]
    assert (cfg.host, cfg.port, cfg.use_ssl, cfg.starttls) == ("imap.example.com", 993, True, False)
    assert (cfg.user, cfg.password, cfg.verify_cert, cfg.timeout) == ("u@example.com", "app-password", True, 20)
    assert cfg.send_id is False  # 非 163 不强制发 ID

    # 3) 输出摘要
    assert out["folder"] == "INBOX" and out["uidvalidity"] == 7
    assert out["candidates"] == 4 and out["fetched"] == 4
    assert out["new"] == 4 and out["duplicate"] == 0
    assert out["queued"] == 2 and out["low"] == 1 and out["failed"] == 1
    assert out["fetch_failed"] == 0
    assert out["watermark"] == {"last_uid_before": 0, "last_uid": 14, "reset": False}
    assert [r["uid"] for r in out["results"]] == [11, 12, 13, 14]
    assert out["results"][0]["state"] == "QUEUED" and out["results"][0]["risk_level"] == "HIGH"
    assert out["results"][1]["state"] == "SCANNED" and out["results"][1]["risk_level"] == "LOW"
    assert out["results"][3]["state"] == "FAILED"
    assert "app-password" not in json.dumps(out, ensure_ascii=False)

    # 4) 落库：来源 imap_poll、带位置 (folder, uidvalidity, uid)、不落原文路径
    store = LocalStore(db)
    try:
        rows = [dict(r) for r in store.conn.execute(
            "SELECT local_case_id, ingest_source, priority, state, folder, uidvalidity, uid, eml_path,"
            " risk_level, risk_score FROM mail_queue ORDER BY uid"
        ).fetchall()]
        assert len(rows) == 4
        assert [r["uid"] for r in rows] == [11, 12, 13, 14]
        for r in rows:
            assert r["ingest_source"] == "imap_poll"
            assert r["priority"] == 1
            assert r["folder"] == "INBOX" and r["uidvalidity"] == 7
            assert r["eml_path"] is None  # 在线邮件不落盘
        assert [r["state"] for r in rows] == ["QUEUED", "SCANNED", "QUEUED", "FAILED"]

        cases = [dict(r) for r in store.conn.execute(
            "SELECT local_case_id, folder, uidvalidity, uid, eml_path FROM local_cases ORDER BY uid"
        ).fetchall()]
        assert [c["uid"] for c in cases] == [11, 12, 13]
        assert all(c["folder"] == "INBOX" and c["uidvalidity"] == 7 and c["eml_path"] is None for c in cases)

        wm = store.get_watermark("local", "INBOX")
        assert wm is not None and wm["uidvalidity"] == 7 and wm["last_uid"] == 14

        # 定位号可反查，且带上在线位置
        row = store.lookup(out["results"][0]["local_case_id"])
        assert row is not None and row["folder"] == "INBOX" and row["uid"] == 11
        assert row["state"] == "QUEUED"
    finally:
        store.close()

    # 5) 隐私红线：库里没有正文/主题原文/明文邮箱，也没有把邮件导出成 .eml
    raw_db = db.read_bytes()
    for forbidden in ["12月工资条".encode(), b"hr@corp-finance.com", b"employee@corp-finance.com",
                      b"u@example.com"]:
        assert forbidden not in raw_db, f"本地库出现禁止存储内容: {forbidden!r}"
    assert list(tmp_path.glob("*.eml")) == []


def test_imap_second_run_is_incremental_and_dedupes(tmp_path, cfg_home, monkeypatch, capsys,
                                                     sample_bytes):
    db = tmp_path / "imap.sqlite3"
    install_fake(monkeypatch, uidvalidity=7, uids=[11, 12],
                 messages={11: sample_bytes("N-01"), 12: sample_bytes("N-09")})
    assert _run_imap(db) == 0
    first = _out(capsys)
    assert first["new"] == 2 and first["watermark"]["last_uid"] == 12

    # 第二次：水位 12 → 走 search_uids_after(12)，只看到 13(新) 与 14(同内容重复)
    state = install_fake(
        monkeypatch, uidvalidity=7, uids=[11, 12, 13, 14],
        messages={13: sample_bytes("M-15"), 14: sample_bytes("N-01")},
    )
    assert _run_imap(db) == 0
    out = _out(capsys)
    calls = state["calls"]
    assert ("search_uids_after", 12) in calls
    assert not any(c[0] == "search_uids" for c in calls)
    assert [c[1] for c in calls if c[0] == "fetch_peek"] == [13, 14]
    assert out["candidates"] == 2 and out["fetched"] == 2
    assert out["new"] == 1 and out["duplicate"] == 1
    assert out["queued"] == 1
    assert out["watermark"] == {"last_uid_before": 12, "last_uid": 14, "reset": False}
    assert out["results"][1]["duplicate"] is True

    store = LocalStore(db)
    try:
        assert store.conn.execute("SELECT COUNT(*) FROM mail_queue").fetchone()[0] == 3
        assert store.get_watermark("local", "INBOX")["last_uid"] == 14
    finally:
        store.close()


def test_imap_uidvalidity_change_rebuilds_watermark(tmp_path, cfg_home, monkeypatch, capsys,
                                                    sample_bytes):
    db = tmp_path / "imap.sqlite3"
    store = LocalStore(db)
    try:
        store.set_watermark("local", "INBOX", uidvalidity=7, last_uid=400)
    finally:
        store.close()

    state = install_fake(monkeypatch, uidvalidity=9, uids=[1], messages={1: sample_bytes("N-01")})
    assert _run_imap(db) == 0
    out = _out(capsys)
    calls = state["calls"]
    assert ("search_uids", "ALL") in calls            # UIDVALIDITY 变了 → 从头拉
    assert not any(c[0] == "search_uids_after" for c in calls)
    assert out["uidvalidity"] == 9
    assert out["watermark"] == {"last_uid_before": 0, "last_uid": 1, "reset": True}
    assert out["new"] == 1 and out["low"] == 1

    store = LocalStore(db)
    try:
        wm = store.get_watermark("local", "INBOX")
        assert wm["uidvalidity"] == 9 and wm["last_uid"] == 1
        row = store.conn.execute("SELECT uidvalidity, uid FROM mail_queue").fetchone()
        assert row["uidvalidity"] == 9 and row["uid"] == 1
    finally:
        store.close()


def test_imap_limit_only_processes_newest_n(tmp_path, cfg_home, monkeypatch, capsys, sample_bytes):
    db = tmp_path / "imap.sqlite3"
    state = install_fake(
        monkeypatch, uidvalidity=3, uids=[1, 2, 3, 4, 5],
        messages={4: sample_bytes("N-01"), 5: sample_bytes("N-09")},
    )
    assert _run_imap(db, "--limit", "2") == 0
    out = _out(capsys)
    assert [c[1] for c in state["calls"] if c[0] == "fetch_peek"] == [4, 5]
    assert out["candidates"] == 2 and out["fetched"] == 2
    assert out["watermark"]["last_uid"] == 5
    assert list(tmp_path.glob("*.eml")) == []

    # --limit 0 表示不限制：全部候选都处理
    state = install_fake(
        monkeypatch, uidvalidity=3, uids=[1, 2, 3],
        messages={1: sample_bytes("N-01"), 2: sample_bytes("N-09"), 3: sample_bytes("M-01")},
    )
    assert _run_imap(tmp_path / "all.sqlite3", "--limit", "0") == 0
    out = _out(capsys)
    assert [c[1] for c in state["calls"] if c[0] == "fetch_peek"] == [1, 2, 3]
    assert out["candidates"] == 3 and out["fetched"] == 3


def test_imap_fetch_failure_is_reported_and_others_still_processed(tmp_path, cfg_home, monkeypatch,
                                                                   capsys, sample_bytes):
    db = tmp_path / "imap.sqlite3"
    install_fake(
        monkeypatch, uidvalidity=3, uids=[1, 2, 3], fetch_none=(2,),
        messages={1: sample_bytes("N-01"), 3: sample_bytes("N-09")},
    )
    assert _run_imap(db) == 0
    out = _out(capsys)
    assert out["fetched"] == 2 and out["fetch_failed"] == 1 and out["new"] == 2
    assert out["results"][1] == {"uid": 2, "state": "FETCH_FAILED"}
    assert out["watermark"]["last_uid"] == 3


def test_imap_starttls_sandbox_flags_and_default_port(tmp_path, cfg_home, monkeypatch, capsys):
    db = tmp_path / "sandbox.sqlite3"
    state = install_fake(monkeypatch, uidvalidity=1, uids=[], messages={})
    rc = cli.main([
        "imap", "--host", "127.0.0.1", "--port", "31143",
        "--user", "agent", "--password", "testpass",
        "--no-verify-cert", "--send-id", "--folder", "Archive",
        "--account", "work", "--timeout", "5", "--db", str(db),
    ])
    assert rc == 0
    cfg = state["cfg"]
    assert (cfg.host, cfg.port, cfg.use_ssl, cfg.starttls) == ("127.0.0.1", 31143, False, True)
    assert cfg.verify_cert is False and cfg.send_id is True and cfg.timeout == 5
    out = _out(capsys)
    assert out["folder"] == "Archive" and out["account"] == "work"
    assert out["candidates"] == 0 and out["fetched"] == 0
    assert out["watermark"] == {"last_uid_before": 0, "last_uid": 0, "reset": False}
    store = LocalStore(db)
    try:
        wm = store.get_watermark("work", "Archive")
        assert wm is not None and wm["uidvalidity"] == 1 and wm["last_uid"] == 0
    finally:
        store.close()

    # 不加 --ssl 且不写 --port → STARTTLS 默认端口 143
    state2 = install_fake(monkeypatch, uidvalidity=1, uids=[])
    assert cli.main(["imap", "--host", "mail.example.com", "--user", "u", "--password", "p",
                     "--db", str(tmp_path / "d2.sqlite3")]) == 0
    cfg2 = state2["cfg"]
    assert (cfg2.port, cfg2.use_ssl, cfg2.starttls) == (143, False, True)
    capsys.readouterr()


def test_imap_163_host_auto_sends_id_and_folder_account_flags(tmp_path, cfg_home, monkeypatch,
                                                              capsys, sample_bytes):
    db = tmp_path / "163.sqlite3"
    state = install_fake(monkeypatch, uidvalidity=1, uids=[1], messages={1: sample_bytes("N-09")})
    rc = cli.main([
        "imap", "--host", "imap.163.com", "--ssl", "--user", "someone@163.com",
        "--password", "auth-code", "--folder", "INBOX", "--account", "work",
        "--db", str(db),
    ])
    assert rc == 0
    cfg = state["cfg"]
    assert (cfg.host, cfg.port, cfg.use_ssl) == ("imap.163.com", 993, True)
    assert cfg.send_id is True  # 163.com 自动发 RFC 2971 ID
    out = _out(capsys)
    assert out["folder"] == "INBOX" and out["account"] == "work"
    store = LocalStore(db)
    try:
        assert store.get_watermark("work", "INBOX")["last_uid"] == 1
        assert b"someone@163.com" not in db.read_bytes()  # 不把明文邮箱写进本地库
    finally:
        store.close()


# --------------------------- 参数校验与错误文案 ---------------------------
def test_imap_missing_host_user_password_is_human_error(tmp_path, cfg_home, capsys):
    rc = cli.main(["imap", "--db", str(tmp_path / "x.sqlite3")])
    assert rc == 2
    err = capsys.readouterr().err
    assert "缺少IMAP 服务器地址" in err and "Traceback" not in err

    rc = cli.main(["imap", "--host", "imap.example.com", "--db", str(tmp_path / "x.sqlite3")])
    assert rc == 2
    assert "缺少邮箱账号" in capsys.readouterr().err

    rc = cli.main(["imap", "--host", "imap.example.com", "--user", "u@example.com",
                   "--db", str(tmp_path / "x.sqlite3")])
    assert rc == 2
    err = capsys.readouterr().err
    assert "缺少 IMAP 密码/授权码" in err and "PHISHGUARD_IMAP_PASSWORD" in err


def test_imap_negative_limit_is_human_error(tmp_path, cfg_home, capsys):
    rc = cli.main(["imap", "--host", "imap.example.com", "--user", "u", "--password", "p",
                   "--limit", "-1", "--db", str(tmp_path / "x.sqlite3")])
    assert rc == 2
    assert "--limit 不能为负数" in capsys.readouterr().err


def test_imap_login_failure_is_human_error_without_traceback(tmp_path, cfg_home, monkeypatch, capsys):
    install_fake(monkeypatch, fail_connect=imaplib.IMAP4.error(b"[AUTHENTICATIONFAILED]"))
    rc = _run_imap(tmp_path / "x.sqlite3")
    assert rc == 1
    err = capsys.readouterr().err
    assert "IMAP 连接/登录失败" in err and "授权码" in err
    assert "Traceback" not in err and "app-password" not in err


def test_imap_password_and_host_user_can_come_from_env(tmp_path, cfg_home, monkeypatch, capsys,
                                                       sample_bytes):
    db = tmp_path / "env.sqlite3"
    monkeypatch.setenv("PHISHGUARD_IMAP_HOST", "imap.163.com")
    monkeypatch.setenv("PHISHGUARD_IMAP_USER", "someone@163.com")
    monkeypatch.setenv("PHISHGUARD_IMAP_PASSWORD", "env-auth-code")
    state = install_fake(monkeypatch, uidvalidity=1, uids=[1], messages={1: sample_bytes("N-09")})
    assert cli.main(["imap", "--ssl", "--db", str(db)]) == 0
    out = _out(capsys)
    cfg = state["cfg"]
    assert (cfg.host, cfg.port, cfg.user, cfg.password) == (
        "imap.163.com", 993, "someone@163.com", "env-auth-code")
    assert cfg.send_id is True
    assert "env-auth-code" not in json.dumps(out, ensure_ascii=False)
    assert b"env-auth-code" not in db.read_bytes()


def test_imap_settings_can_come_from_config_file_with_env_override(tmp_path, cfg_home, monkeypatch,
                                                                   capsys, sample_bytes):
    cfgmod.save_config({
        "imap_host": "imap.config.example", "imap_port": 1993,
        "imap_user": "cfg@example.com", "imap_password": "cfg-pw",
        "imap_folder": "Archive",
    }, cfg_home)
    state = install_fake(monkeypatch, uidvalidity=2, uids=[], messages={})
    assert cli.main(["imap", "--ssl", "--db", str(tmp_path / "cfg.sqlite3")]) == 0
    cfg = state["cfg"]
    assert (cfg.host, cfg.port, cfg.user, cfg.password) == (
        "imap.config.example", 1993, "cfg@example.com", "cfg-pw")
    out = _out(capsys)
    assert out["folder"] == "Archive" and out["account"] == "local"

    # 环境变量覆盖配置文件；显式参数再覆盖环境变量
    monkeypatch.setenv("PHISHGUARD_IMAP_HOST", "imap.env.example")
    state2 = install_fake(monkeypatch, uidvalidity=2, uids=[], messages={})
    assert cli.main(["imap", "--ssl", "--db", str(tmp_path / "cfg2.sqlite3")]) == 0
    assert state2["cfg"].host == "imap.env.example"
    capsys.readouterr()

    state3 = install_fake(monkeypatch, uidvalidity=2, uids=[], messages={})
    assert cli.main(["imap", "--ssl", "--host", "imap.flag.example",
                     "--db", str(tmp_path / "cfg3.sqlite3")]) == 0
    assert state3["cfg"].host == "imap.flag.example"
    capsys.readouterr()


def test_imap_help_has_examples(capsys):
    with pytest.raises(SystemExit) as ei:
        cli.main(["imap", "--help"])
    assert ei.value.code == 0
    out = capsys.readouterr().out
    assert "示例" in out and "phishguard imap" in out
    assert "--ssl" in out and "--folder" in out


# --------------------------- LocalStore 层 ---------------------------
def test_store_process_bytes_records_imap_location_and_watermark(tmp_path, sample_bytes):
    db = tmp_path / "store.sqlite3"
    store = LocalStore(db)
    try:
        raw = sample_bytes("M-15")
        res = store.process_bytes(raw, account_alias="work", ingest_source="imap_poll",
                                  folder="INBOX", uidvalidity=5, uid=42)
        assert res["duplicate"] is False and res["state"] == "QUEUED"
        assert res["folder"] == "INBOX" and res["uid"] == 42
        assert res["local_case_id"].startswith("PG-")

        row = store.conn.execute(
            "SELECT ingest_source, priority, folder, uidvalidity, uid, eml_path FROM mail_queue"
        ).fetchone()
        assert dict(row) == {"ingest_source": "imap_poll", "priority": 1, "folder": "INBOX",
                             "uidvalidity": 5, "uid": 42, "eml_path": None}
        case = store.conn.execute(
            "SELECT account_alias, folder, uidvalidity, uid, eml_path FROM local_cases"
        ).fetchone()
        assert dict(case) == {"account_alias": "work", "folder": "INBOX", "uidvalidity": 5,
                              "uid": 42, "eml_path": None}
        assert store.lookup(res["local_case_id"])["uid"] == 42

        dup = store.process_bytes(raw, account_alias="work", ingest_source="imap_poll",
                                  folder="INBOX", uidvalidity=5, uid=43)
        assert dup["duplicate"] is True and dup["local_case_id"] == res["local_case_id"]
        assert store.conn.execute("SELECT COUNT(*) FROM mail_queue").fetchone()[0] == 1

        # process_imap_bytes 包装：不落盘、位置字段齐全
        res2 = store.process_imap_bytes(sample_bytes("N-09"), account_alias="work",
                                        folder="INBOX", uidvalidity=5, uid=44)
        assert res2["state"] == "SCANNED" and res2["risk_level"] == "LOW"
        row2 = store.conn.execute(
            "SELECT eml_path, folder, uid FROM mail_queue WHERE uid=44").fetchone()
        assert dict(row2) == {"eml_path": None, "folder": "INBOX", "uid": 44}

        assert store.get_watermark("work", "INBOX") is None
        store.set_watermark("work", "INBOX", 5, 42)
        assert store.get_watermark("work", "INBOX")["last_uid"] == 42
        store.set_watermark("work", "INBOX", 6, 7)
        wm = store.get_watermark("work", "INBOX")
        assert wm["uidvalidity"] == 6 and wm["last_uid"] == 7
    finally:
        store.close()
