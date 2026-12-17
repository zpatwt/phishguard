"""21 条规则 L2 覆盖：每条规则至少 1 个正例（命中）+ 1 个反例（不命中）。

- 正例优先复用标准评测集 `sandbox-eval/dataset`（CI 在 pytest 之前先生成）；
- 反例取「完整正确构造但不触发该规则」的邮件（优先用评测集里的正常/非命中样本）；
- R-BL-001 / R-BL-002 需要带黑名单的规则包才能触发，这里按评测约定注入
  `blacklists.attachment_sha256` / `blacklists.sender_domains`；
- 黑名单规则的反例额外做「不注入即不命中」的对照，验证规则只在黑名单命中时生效。

用例按规则 id 参数化（见 RUNBOOK），因此 pytest 节点 ID 里带规则编号，可直接用于
`scripts/build_rule_coverage.py` 生成 `docs/规则覆盖矩阵.md`。
"""
from __future__ import annotations

import copy
import hashlib
import json
from email.message import EmailMessage
from email.policy import SMTP
from pathlib import Path

import pytest

from phishguard.pipeline import scan_bytes
from phishguard.rules_engine import evaluate, load_rules
from phishguard.parser import parse_mail

REPO_ROOT = Path(__file__).resolve().parents[2]
DATASET_DIR = REPO_ROOT / "sandbox-eval" / "dataset"
MANIFEST = DATASET_DIR / "manifest.json"
RULES_PATH = REPO_ROOT / "shared" / "rules.json"

DIM_ORDER = ["identity_auth", "lookalike_domain", "phishing_url", "attachment_magic", "blacklist_bait"]

# 反例构造器使用的固定内容（与评测集样本保持一致的字节级构造）
PE_MZ = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00" + b"\x00" * 48
HTML_ATTACH = (
    b'<!DOCTYPE html><html><body><form action="https://evil.example/login">'
    b'<input type="text" name="u"><input type="password" name="p"></form></body></html>'
)
PDF_MIN = b"%PDF-1.4\n1 0 obj<</Type/Catalog>>endobj\ntrailer<<>>\n%%EOF\n"
# R-BL-001 需要「黑名单里的附件 SHA256」：内容只用于算哈希，不进任何样本正文
BL_MARKER = b"PHISHGUARD-BLACKLIST-MARKER-ONLY-FOR-R-BL-001"
BL_MARKER_SHA = hashlib.sha256(BL_MARKER).hexdigest()
BL_SENDER_DOMAIN = "blocked-partner.xyz"

# 反例复用的评测集样本：校验它「确实不命中」被断言规则，跨规则负样本更真实
COUNTER_EXAMPLE_SAMPLE = {
    "R-AUTH-001": "N-03",
    "R-AUTH-002": "N-01",
    "R-AUTH-003": "N-01",
    "R-AUTH-004": "N-04",
    "R-AUTH-005": "N-05",
    "R-DOM-001": "N-03",
    "R-DOM-002": "N-05",
    "R-DOM-003": "N-05",
    "R-URL-001": "N-06",
    "R-URL-002": "N-10",
    "R-URL-003": "N-02",
    "R-URL-004": "N-02",
    "R-URL-005": "N-02",
    "R-ATT-001": "N-04",
    "R-ATT-002": "N-03",
    "R-ATT-003": "N-04",
    "R-ATT-004": "N-03",
    "R-ATT-005": "N-04",
    "R-BL-001": "N-03",
    "R-BL-002": "N-05",
    "R-BAIT-001": "N-01",
}


def _manifest() -> dict:
    assert MANIFEST.exists(), "请先运行 python3 sandbox-eval/generate_dataset.py 生成评测集"
    return json.loads(MANIFEST.read_text(encoding="utf-8"))


def _sample_file(sample_id: str) -> Path:
    for s in _manifest()["samples"]:
        if s["id"] == sample_id:
            return DATASET_DIR / s["file"]
    raise KeyError(sample_id)


def _sample_raw(sample_id: str) -> bytes:
    return _sample_file(sample_id).read_bytes()


def _make_mail(
    *,
    from_name: str,
    from_addr: str,
    to_addr: str = "employee@corp-finance.com",
    subject: str,
    text: str | None = None,
    html: str | None = None,
    reply_to: str | None = None,
    return_path: str | None = None,
    auth_headers: list[str] | None = None,
    attachments: list[dict] | None = None,
) -> bytes:
    """构造一封「干净」的 .eml：除显式给出的特征外，不触发任何规则。

    干净基线 = Return-Path 与发件域同域 + Authentication-Results 全 pass + 无外链附件。
    """
    msg = EmailMessage(policy=SMTP)
    msg["From"] = f"{from_name} <{from_addr}>" if from_name else from_addr
    msg["To"] = to_addr
    msg["Subject"] = subject
    msg["Date"] = "Tue, 15 Dec 2026 10:00:00 +0800"
    msg["Message-ID"] = f"<{hashlib.sha256((from_addr + subject).encode()).hexdigest()[:16]}@mail.example>"
    if return_path is not None:
        msg["Return-Path"] = f"<{return_path}>"
    if reply_to:
        msg["Reply-To"] = reply_to
    for h in auth_headers or []:
        msg["Authentication-Results"] = h
    if html is not None:
        msg.set_content(text or "")
        msg.add_alternative(html, subtype="html")
    else:
        msg.set_content(text or "")
    for att in attachments or []:
        msg.add_attachment(
            att["content"],
            maintype=att.get("maintype", "application"),
            subtype=att.get("subtype", "octet-stream"),
            filename=att["filename"],
        )
    return msg.as_bytes()


def _blacklist_pkg(rules_pkg: dict, *, sha: bool = False, sender: bool = False) -> dict:
    """评测专用规则包副本：注入黑名单，不影响 shared/rules.json 的默认 blacklists。"""
    pkg = copy.deepcopy(rules_pkg)
    bl = pkg.setdefault("blacklists", {})
    if sha:
        entries = list(bl.get("attachment_sha256") or [])
        if BL_MARKER_SHA not in entries:
            entries.append(BL_MARKER_SHA)
        bl["attachment_sha256"] = entries
    if sender:
        entries = list(bl.get("sender_domains") or [])
        if BL_SENDER_DOMAIN not in entries:
            entries.append(BL_SENDER_DOMAIN)
        bl["sender_domains"] = entries
    return pkg


def _evidences(raw: bytes, pkg: dict) -> list[dict]:
    return evaluate(parse_mail(raw), pkg).evidences


def _rule_ids(raw: bytes, pkg: dict) -> set[str]:
    return {e["rule_id"] for e in _evidences(raw, pkg)}


# --------------------------------------------------------------------------------------
# 每条规则的「正例」样本与「反例」构造
# --------------------------------------------------------------------------------------
POSITIVE_SAMPLE = {
    "R-AUTH-001": "M-01",    # Reply-To 外部域 != 发件域
    "R-AUTH-002": "M-02",    # 顶部认证头 spf=fail
    "R-AUTH-003": "M-02",    # 两条互相冲突的认证结果头
    "R-AUTH-004": "M-01",    # 显示名含财务总监
    "R-AUTH-005": "M-01",    # Return-Path 缺失
    "R-DOM-001": "M-04",     # 0→o 归一化后同主体异后缀
    "R-DOM-002": "M-05",     # 编辑距离 1
    "R-DOM-003": "M-06",     # Punycode 同形域
    "R-URL-001": "M-07",     # 锚文本域名错位
    "R-URL-002": "M-07",     # IP 直连链接
    "R-URL-003": "M-08",     # bit.ly 短链
    "R-URL-004": "M-08",     # HTML 密码输入框
    "R-URL-005": "M-09",     # 纯图外链
    "R-ATT-001": "M-10",     # invoice.pdf.exe 双后缀
    "R-ATT-002": "M-11",     # 声明 .pdf 实为 MZ（floor 80）
    "R-ATT-003": "M-12",     # OOXML 内含 vbaProject.bin（floor 65）
    "R-ATT-004": "M-13",     # HTML 附件假登录页
    "R-ATT-005": "M-14",     # 文件名含 RTLO
    "R-BL-001": "BL-01",     # 附件 SHA256 命中黑名单（评测集专用样本）
    "R-BL-002": "BL-02",     # 发件域命中黑名单（评测集专用样本）
    "R-BAIT-001": "M-04",    # 诱饵类别词「紧急付款/发票」
}


@pytest.fixture(scope="module")
def neg_mails() -> dict[str, bytes]:
    """为每条规则构造一封「完整无误但不触发该规则」的邮件的统一构造点。"""
    pass_auth = "mx.corp-finance.com; spf=pass dkim=pass dmarc=pass"
    ok_subject = "例行通知"
    ok_text = "本邮件为内部例行通知，内容与财务、账号、链接无关，请知悉。"

    return {
        # 前缀 AUTH：先给干净基线，再只为「要测试的规则」打开对应特征
        "r-auth-001": _make_mail(
            from_name="IT Support", from_addr="it-support@mail.corp-finance.com",
            subject="例行通知", text=ok_text, return_path="it-support@mail.corp-finance.com",
            auth_headers=[pass_auth], reply_to="it-support@corp-finance.com",
        ),
        "r-auth-002": _make_mail(
            from_name="IT Support", from_addr="it-support@mail.corp-finance.com",
            subject="例行通知", text=ok_text, return_path="it-support@mail.corp-finance.com",
            auth_headers=["mx.corp-finance.com; spf=softfail dkim=none dmarc=neutral"],
        ),
        "r-auth-003": _make_mail(
            from_name="IT Support", from_addr="it-support@mail.corp-finance.com",
            subject="例行通知", text=ok_text, return_path="it-support@mail.corp-finance.com",
            auth_headers=[pass_auth, "relay.partner.example; spf=pass dkim=pass dmarc=pass"],
        ),
        "r-auth-004": _make_mail(
            from_name="IT Support", from_addr="it-support@mail.corp-finance.com",
            subject="例行通知", text=ok_text, return_path="it-support@mail.corp-finance.com",
            auth_headers=[pass_auth],
        ),
        "r-auth-005": _make_mail(
            from_name="IT Support", from_addr="it-support@corp-finance.com",
            subject="例行通知", text=ok_text, return_path="it-support@corp-finance.com",
            auth_headers=[pass_auth],
        ),
        # 前缀 DOM：发件域用与保护域无关的外部域，并保持其余维度干净
        "r-dom-001": _make_mail(
            from_name="Partner", from_addr="notice@partner-bank.example",
            subject="例行通知", text=ok_text, return_path="notice@partner-bank.example",
            auth_headers=[pass_auth],
        ),
        "r-dom-002": _make_mail(
            from_name="Partner", from_addr="notice@partner-bank.example",
            subject="例行通知", text=ok_text, return_path="notice@partner-bank.example",
            auth_headers=[pass_auth],
        ),
        "r-dom-003": _make_mail(
            from_name="Partner", from_addr="notice@partner-bank.example",
            subject="例行通知", text=ok_text, return_path="notice@partner-bank.example",
            auth_headers=[pass_auth],
        ),
        # 前缀 URL：正文里给一个「锚文本不含域名、非 IP、非短链」的正常链接
        "r-url-001": _make_mail(
            from_name="Partner", from_addr="notice@partner-bank.example", subject="例行通知",
            text="如需查看详情，请访问官方页面。",
            html='<html><body><p>如需查看详情，请访问官方页面，感谢您的配合与关注。</p>'
                 '<p><a href="https://portal.partner-bank.example/docs">查看详情</a></p></body></html>',
            return_path="notice@partner-bank.example", auth_headers=[pass_auth],
        ),
        "r-url-002": _make_mail(
            from_name="Partner", from_addr="notice@partner-bank.example", subject="例行通知",
            text="正文纯文本提及 IP 192.168.1.20，但不是链接主机。",
            return_path="notice@partner-bank.example", auth_headers=[pass_auth],
        ),
        "r-url-003": _make_mail(
            from_name="Partner", from_addr="notice@partner-bank.example", subject="例行通知",
            text="如需查看详情，请访问官方页面。",
            html='<html><body><p>如需查看详情，请访问官方页面，感谢您的配合与关注。</p>'
                 '<p><a href="https://portal.partner-bank.example/docs">查看详情</a></p></body></html>',
            return_path="notice@partner-bank.example", auth_headers=[pass_auth],
        ),
        "r-url-004": _make_mail(
            from_name="Partner", from_addr="notice@partner-bank.example", subject="例行通知",
            text="正文里的 password 只是纯文本单词，不是表单输入框。",
            html='<html><body><p>正文里的 password 只是纯文本单词，不是表单输入框，请忽略即可。</p>'
                 '<p><a href="https://portal.partner-bank.example/docs">查看详情</a></p></body></html>',
            return_path="notice@partner-bank.example", auth_headers=[pass_auth],
        ),
        "r-url-005": _make_mail(
            from_name="Partner", from_addr="notice@partner-bank.example", subject="例行通知",
            text="正文有效文本足够长，外链不含图片，因此不命中纯图外链规则。",
            html='<html><body><p>正文有效文本足够长，外链不含图片，因此不命中纯图外链规则。</p>'
                 '<p><a href="https://portal.partner-bank.example/docs">查看详情</a></p></body></html>',
            return_path="notice@partner-bank.example", auth_headers=[pass_auth],
        ),
        # 前缀 ATT：正常附件类型配正常魔数 / 单后缀 / 正常 ZIP 目录 / 正常文件名
        "r-att-001": _make_mail(
            from_name="Partner", from_addr="notice@partner-bank.example", subject="例行通知",
            text="附件为单后缀的正常 PDF 文件，请查收。",
            return_path="notice@partner-bank.example", auth_headers=[pass_auth],
            attachments=[{"filename": "statement.pdf", "content": PDF_MIN,
                          "maintype": "application", "subtype": "pdf"}],
        ),
        "r-att-002": _make_mail(
            from_name="Partner", from_addr="notice@partner-bank.example", subject="例行通知",
            text="附件为声明 .pdf 且魔数确为 PDF 的文件。",
            return_path="notice@partner-bank.example", auth_headers=[pass_auth],
            attachments=[{"filename": "statement.pdf", "content": PDF_MIN,
                          "maintype": "application", "subtype": "pdf"}],
        ),
        "r-att-003": _make_mail(
            from_name="Partner", from_addr="notice@partner-bank.example", subject="例行通知",
            text="附件为正常 PDF，不含 ZIP 目录。",
            return_path="notice@partner-bank.example", auth_headers=[pass_auth],
            attachments=[{"filename": "statement.pdf", "content": PDF_MIN,
                          "maintype": "application", "subtype": "pdf"}],
        ),
        "r-att-004": _make_mail(
            from_name="Partner", from_addr="notice@partner-bank.example", subject="例行通知",
            text="附件为普通 PDF，不是 HTML/SVG。",
            return_path="notice@partner-bank.example", auth_headers=[pass_auth],
            attachments=[{"filename": "statement.pdf", "content": PDF_MIN,
                          "maintype": "application", "subtype": "pdf"}],
        ),
        "r-att-005": _make_mail(
            from_name="Partner", from_addr="notice@partner-bank.example", subject="例行通知",
            text="附件文件名不含双向控制字符，扩展名长度正常。",
            return_path="notice@partner-bank.example", auth_headers=[pass_auth],
            attachments=[{"filename": "statement.pdf", "content": PDF_MIN,
                          "maintype": "application", "subtype": "pdf"}],
        ),
        # 前缀 BL：黑名单反例（规则包已注入黑名单，但样本不含对应黑名单实体）
        "r-bl-001": _make_mail(
            from_name="Partner", from_addr="notice@partner-bank.example", subject="例行通知",
            text="附件 SHA256 不在平台黑名单中。",
            return_path="notice@partner-bank.example", auth_headers=[pass_auth],
            attachments=[{"filename": "statement.pdf", "content": PDF_MIN,
                          "maintype": "application", "subtype": "pdf"}],
        ),
        "r-bl-002": _make_mail(
            from_name="Partner", from_addr="notice@partner-bank.example", subject="例行通知",
            text="发件域不在平台黑名单中。",
            return_path="notice@partner-bank.example", auth_headers=[pass_auth],
        ),
        # 前缀 BAIT：主题与正文均不含任何诱饵类别词
        "r-bait-001": _make_mail(
            from_name="Partner", from_addr="notice@partner-bank.example", subject=ok_subject,
            text=ok_text, return_path="notice@partner-bank.example", auth_headers=[pass_auth],
        ),
    }


def _counter_spec(rule_id: str) -> tuple[str, str]:
    """返回 (反例说明, neg_mails 中的键)。"""
    kind = rule_id.split("-")[1].lower()
    return f"自建干净样本不触发 {rule_id}", f"r-{kind}-{rule_id.split('-')[2]}"


@pytest.fixture(scope="session")
def pkg_with_blacklists(rules_pkg) -> dict:
    return _blacklist_pkg(rules_pkg, sha=True, sender=True)


def test_rules_package_has_21_rules(rules_pkg):
    rule_ids = [r["id"] for r in rules_pkg["rules"]]
    assert len(rule_ids) == 21, f"规则包应有 21 条规则，实际 {len(rule_ids)}"
    assert len(set(rule_ids)) == 21, "规则 ID 存在重复"


def test_default_package_blacklists_are_empty(rules_pkg):
    """shared/rules.json 的默认 blacklists 保持空表（黑名单仅由评测/平台注入）。"""
    assert rules_pkg["blacklists"]["sender_domains"] == []
    assert rules_pkg["blacklists"]["attachment_sha256"] == []
    assert rules_pkg["blacklists"]["protected_domains"] == ["corp-finance.com"]


@pytest.mark.parametrize("rule_id", [r["id"] for r in json.loads(RULES_PATH.read_text(encoding="utf-8"))["rules"]])
def test_rule_positive(rule_id, rules_pkg, pkg_with_blacklists):
    """L2 正例：至少一个样本命中该规则（黑名单规则用注入黑名单的评测规则包）。"""
    pkg = pkg_with_blacklists if rule_id.startswith("R-BL-") else rules_pkg
    if rule_id.startswith("R-BL-"):
        raw = _sample_raw(POSITIVE_SAMPLE[rule_id])
    else:
        raw = _sample_raw(POSITIVE_SAMPLE[rule_id])
    ids = _rule_ids(raw, pkg)
    assert rule_id in ids, f"{rule_id} 正例样本 {POSITIVE_SAMPLE[rule_id]} 未命中，实际命中 {sorted(ids)}"


@pytest.mark.parametrize("rule_id", [r["id"] for r in json.loads(RULES_PATH.read_text(encoding="utf-8"))["rules"]])
def test_rule_negative(rule_id, rules_pkg, pkg_with_blacklists, neg_mails):
    """L2 反例：样本具备完整邮件结构但不命中该规则（跨规则负样本更真实）。"""
    pkg = pkg_with_blacklists if rule_id.startswith("R-BL-") else rules_pkg
    sample_id = COUNTER_EXAMPLE_SAMPLE[rule_id]
    raw = _sample_raw(sample_id)
    ids = _rule_ids(raw, pkg)
    assert rule_id not in ids, f"{rule_id} 反例样本 {sample_id} 意外命中"

    _, key = _counter_spec(rule_id)
    constructed = neg_mails[key]
    ids2 = _rule_ids(constructed, pkg)
    assert rule_id not in ids2, f"{rule_id} 自建反例 {key} 意外命中，实际命中 {sorted(ids2)}"


def test_bl_001_requires_blacklist_entry(rules_pkg, sample_bytes):
    """R-BL-001 的对照：不注入 blacklists.attachment_sha256 时不命中，注入后命中。"""
    raw = sample_bytes("BL-01")
    assert "R-BL-001" not in _rule_ids(raw, rules_pkg), "默认规则包不应命中 R-BL-001"
    assert "R-BL-001" in _rule_ids(raw, _blacklist_pkg(rules_pkg, sha=True))


def test_bl_002_requires_blacklist_entry(rules_pkg, sample_bytes):
    """R-BL-002 的对照：不注入 blacklists.sender_domains 时不命中，注入后命中。"""
    raw = sample_bytes("BL-02")
    assert "R-BL-002" not in _rule_ids(raw, rules_pkg), "默认规则包不应命中 R-BL-002"
    assert "R-BL-002" in _rule_ids(raw, _blacklist_pkg(rules_pkg, sender=True))


def test_every_rule_covered_in_matrix(rules_pkg):
    """覆盖矩阵完整性：21 条规则的评测集命中次数（评测样本命中而非测试样本）。"""
    manifest = _manifest()
    hit: set[str] = set()
    for s in manifest["samples"]:
        hit.update(s["expected"].get("rules") or [])
    all_ids = [r["id"] for r in rules_pkg["rules"]]
    missing = [r for r in all_ids if r not in hit]
    assert missing == [], f"评测集未覆盖的规则: {missing}"


def test_blacklist_samples_do_not_shift_existing_expectations(rules_pkg):
    """补 BL 样本不得改变既有 30 封的预期：其余样本预期规则里不出现 R-BL-*。"""
    manifest = _manifest()
    for s in manifest["samples"]:
        if s["id"].startswith("BL-"):
            continue
        rules = s["expected"].get("rules") or []
        assert not any(r.startswith("R-BL-") for r in rules), f"{s['id']} 预期里出现了黑名单规则"
