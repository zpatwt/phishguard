#!/usr/bin/env python3
"""PhishGuard 标准评测集生成器（32 封：20 恶意 + 10 正常 + 2 畸形/边界）。

用法：
    python3 sandbox-eval/generate_dataset.py            # 生成全部样本与 manifest.json
    python3 sandbox-eval/generate_dataset.py --check    # 仅校验 manifest 与规则包一致性
    python3 sandbox-eval/generate_dataset.py --skip-oversize  # 跳过 26MB 超大样本

输出：
    sandbox-eval/dataset/manifest.json   # 样本清单与预期规则/分数（提交 Git）
    sandbox-eval/dataset/**/*.eml        # 生成的邮件样本（可由脚本随时重建，不提交 Git）
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import zipfile
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.policy import SMTP
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RULES_PATH = ROOT / "shared" / "rules.json"
OUT_DIR = Path(__file__).resolve().parent / "dataset"

DIM_ORDER = ["identity_auth", "lookalike_domain", "phishing_url", "attachment_magic", "blacklist_bait"]
TZ = timezone(timedelta(hours=8))
BASE_TIME = datetime(2026, 12, 15, 10, 0, 0, tzinfo=TZ)


def load_rules() -> dict:
    return json.loads(RULES_PATH.read_text(encoding="utf-8"))


def expected_for(rule_ids: list[str], rules_pkg: dict) -> dict:
    by_id = {r["id"]: r for r in rules_pkg["rules"]}
    ordered = sorted(set(rule_ids), key=lambda rid: (DIM_ORDER.index(by_id[rid]["dimension"]), rid))
    sum_w = sum(by_id[r]["weight"] for r in ordered)
    floor = max([by_id[r]["floor"] or 0 for r in ordered], default=0)
    score = min(100, max(sum_w, floor))
    level = "LOW" if score <= 29 else ("MEDIUM" if score <= 64 else "HIGH")
    return {
        "rules": ordered,
        "sum_weights": sum_w,
        "override_floor": floor,
        "risk_score": score,
        "risk_level": level,
    }


def make_mail(
    *,
    from_name: str,
    from_addr: str,
    to_addr: str,
    subject: str,
    text: str | None = None,
    html: str | None = None,
    reply_to: str | None = None,
    return_path: str | None = None,
    auth_headers: list[str] | None = None,
    attachments: list[dict] | None = None,
    message_id: str | None = None,
    extra_headers: list[tuple[str, str]] | None = None,
) -> bytes:
    msg = EmailMessage(policy=SMTP)
    msg["From"] = f"{from_name} <{from_addr}>" if from_name else from_addr
    msg["To"] = to_addr
    msg["Subject"] = subject
    msg["Date"] = BASE_TIME.strftime("%a, %d %b %Y %H:%M:%S +0800")
    msg["Message-ID"] = message_id or f"<{hashlib.sha256((from_addr + subject).encode()).hexdigest()[:16]}@mail.example>"
    if return_path is not None:
        msg["Return-Path"] = f"<{return_path}>"
    if reply_to:
        msg["Reply-To"] = reply_to
    if extra_headers:
        for k, v in extra_headers:
            msg[k] = v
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


def zip_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


DOCX_NORMAL = zip_bytes({
    "[Content_Types].xml": b'<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>',
    "word/document.xml": b'<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Employee Handbook</w:t></w:r></w:p></w:body></w:document>',
})
DOCX_MACRO = zip_bytes({
    "[Content_Types].xml": b'<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>',
    "word/document.xml": b'<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Report</w:t></w:r></w:p></w:body></w:document>',
    "word/vbaProject.bin": b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 64,
})
PDF_MIN = b"%PDF-1.4\n1 0 obj<</Type/Catalog>>endobj\ntrailer<<>>\n%%EOF\n"
PE_MZ = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00" + b"\x00" * 48
HTML_ATTACH = b'<!DOCTYPE html><html><body><form action="https://evil.example/login"><input type="text" name="u"><input type="password" name="p"></form></body></html>'
BROKEN_ZIP = b"PK\x03\x04" + b"\x14\x00\x00\x00\x08\x00" + bytes(range(64)) * 2  # 无中央目录

PASS_AUTH = "mx.corp-finance.com; spf=pass dkim=pass dmarc=pass"

# ---- 黑名单维度（R-BL-001 / R-BL-002）专用：由 run_evaluation.py / 测试把下面两个值
# 注入评测用规则包的 blacklists；shared/rules.json 的默认 blacklists 仍为空表。
BL_MARKER = b"PHISHGUARD-BLACKLIST-MARKER-ONLY-FOR-R-BL-001"
BL_ATTACHMENT_SHA256 = hashlib.sha256(BL_MARKER).hexdigest()
BL_SENDER_DOMAIN = "blocked-partner.xyz"


def build_samples(rules_pkg: dict, include_oversize: bool = True) -> list[dict]:
    S: list[dict] = []

    def add(sid: str, category: str, filename: str, raw: bytes, rule_ids: list[str] | None, notes: str,
            expected_override: dict | None = None):
        if expected_override is not None:
            expected = expected_override
        else:
            expected = expected_for(rule_ids or [], rules_pkg)
        S.append({
            "id": sid,
            "category": category,
            "file": filename,
            "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "expected": expected,
            "notes": notes,
            "_raw": raw,
        })

    # ================= 恶意 18 封 =================
    add("M-01", "malicious", "malicious/M-01-auth-impersonation.eml", make_mail(
        from_name="财务总监 王总", from_addr="cfo@mail-corp-finance.top", to_addr="employee@corp-finance.com",
        subject="关于季度预算的内部沟通",
        text="王总：请查收本季度预算草案，有任何问题请直接回复本邮件。",
        reply_to="cfo@external-collect.top", return_path=None,
    ), ["R-AUTH-001", "R-AUTH-004", "R-AUTH-005"], "显示名冒充财务总监 + 回复域外部 + Return-Path 缺失（60 分中危）")

    add("M-02", "malicious", "malicious/M-02-auth-header-conflict.eml", make_mail(
        from_name="IT Service", from_addr="notice@mail-corp-finance.top", to_addr="employee@corp-finance.com",
        subject="系统例行维护通知",
        text="本周末将进行系统例行维护，请提前保存工作。",
        return_path="notice@mail-corp-finance.top",
        auth_headers=["mx.corp-finance.com; spf=fail dkim=none dmarc=none",
                      "relay.partner.example; spf=pass dkim=pass dmarc=pass"],
    ), ["R-AUTH-002", "R-AUTH-003"], "顶部认证头 spf=fail 且两条认证结果头互相冲突（35 分中危）")

    add("M-03", "malicious", "malicious/M-03-brand-display-reply.eml", make_mail(
        from_name="corp-finance 安全中心", from_addr="security@corp-finance-secure.com",
        to_addr="employee@corp-finance.com", subject="安全策略更新说明",
        text="请阅读本季度安全策略更新说明。",
        reply_to="security@reply-external.top", return_path=None,
    ), ["R-AUTH-001", "R-AUTH-004", "R-AUTH-005"], "显示名含保护域品牌词 + 回复域异域 + 退信地址缺失（60 分中危）")

    add("M-04", "malicious", "malicious/M-04-lookalike-homoglyph.eml", make_mail(
        from_name="Billing", from_addr="billing@c0rp-finance.xyz", to_addr="employee@corp-finance.com",
        subject="紧急付款通知：发票核验",
        text="请于今日内完成发票核验并安排付款，逾期将影响账期。",
        return_path="billing@c0rp-finance.xyz", auth_headers=[PASS_AUTH],
    ), ["R-DOM-001", "R-BAIT-001"], "同主体异后缀（0→o 归一化后相同）+ 诱饵词（50 分中危）")

    add("M-05", "malicious", "malicious/M-05-lookalike-edit-distance.eml", make_mail(
        from_name="Billing", from_addr="billing@corp-financ.com", to_addr="employee@corp-finance.com",
        subject="发票核验提醒",
        text="您有新的发票需要核验，请查收附件。",
        return_path="billing@corp-financ.com", auth_headers=[PASS_AUTH],
    ), ["R-DOM-002", "R-BAIT-001"], "编辑距离 1 仿冒域 + 诱饵词（45 分中危）")

    add("M-06", "malicious", "malicious/M-06-punycode-homoglyph.eml", make_mail(
        from_name="Account Service", from_addr="alert@xn--crp-finance-rnj.com", to_addr="employee@corp-finance.com",
        subject="账号异常：请重新登录",
        text="检测到您的账号存在异常登录，请尽快重新登录验证身份。",
        return_path="alert@xn--crp-finance-rnj.com", auth_headers=["mx.corp-finance.com; spf=pass dkim=none dmarc=none"],
    ), ["R-DOM-003", "R-BAIT-001"], "Punycode 同形域（西里尔 о 折算后与保护域相同）+ 诱饵词（50 分中危）")

    add("M-07", "malicious", "malicious/M-07-anchor-ip-url.eml", make_mail(
        from_name="Notice", from_addr="notice@secure-mail.top", to_addr="employee@corp-finance.com",
        subject="系统通知",
        html='<html><body><p>请查询最新通知。</p><p><a href="http://203.0.113.10/verify">https://corp-finance.com/login</a></p></body></html>',
        return_path="notice@secure-mail.top",
    ), ["R-URL-001", "R-URL-002"], "锚文本域名错位 + IP 直连（30 分中危）")

    add("M-08", "malicious", "malicious/M-08-shortlink-password.eml", make_mail(
        from_name="News", from_addr="news@promo-center.top", to_addr="employee@corp-finance.com",
        subject="服务更新通知",
        html='<html><body><p>请点击链接查看本次服务更新详情。</p><p><a href="https://bit.ly/3xYzAbc">点此查看</a></p><form action="https://promo-center.top/login"><input type="text" name="u"><input type="password" name="p"></form></body></html>',
        return_path="news@promo-center.top",
    ), ["R-URL-003", "R-URL-004"], "已知短链 + HTML 密码输入框（30 分中危）")

    add("M-09", "malicious", "malicious/M-09-image-link.eml", make_mail(
        from_name="Design", from_addr="design@image-host.top", to_addr="employee@corp-finance.com",
        subject="账号异常，请重新登录",
        html='<html><body><a href="https://secure-checkin.top/x"><img src="https://img.example.net/banner.png" width="600" height="200"></a></body></html>',
        return_path="design@image-host.top",
    ), ["R-URL-005", "R-BAIT-001"], "纯图外链（可见文本 <20 字且 a 包裹 img）+ 诱饵词（30 分中危）")

    add("M-10", "malicious", "malicious/M-10-double-extension.eml", make_mail(
        from_name="HR Service", from_addr="hr@corp-finance.com", to_addr="employee@corp-finance.com",
        subject="年度文件",
        text="请查收本年度资料。",
        return_path="hr@corp-finance.com", auth_headers=[PASS_AUTH],
        attachments=[{"filename": "invoice.pdf.exe", "content": b"MZ" + b"\x00" * 64}],
    ), ["R-ATT-001"], "双后缀 invoice.pdf.exe，声明扩展名 .exe 不再触发魔数伪装（30 分中危）")

    add("M-11", "malicious", "malicious/M-11-fake-pdf-mz.eml", make_mail(
        from_name="Partner Docs", from_addr="finance@partner-docs.top", to_addr="employee@corp-finance.com",
        subject="文件送达",
        text="附件为本次合作文件，请查收。",
        return_path="finance@partner-docs.top", auth_headers=["mx.corp-finance.com; spf=pass dkim=none dmarc=none"],
        attachments=[{"filename": "invoice.pdf", "content": PE_MZ}],
    ), ["R-ATT-002"], "声明 .pdf 实为 MZ 可执行文件，触发底线 80（HIGH）")

    add("M-12", "malicious", "malicious/M-12-macro-docx.eml", make_mail(
        from_name="Cloud Docs", from_addr="billing@cloud-docs.top", to_addr="employee@corp-finance.com",
        subject="合同修订稿",
        text="请查收合同修订稿，如有异议请回复。",
        return_path="billing@cloud-docs.top", auth_headers=["mx.corp-finance.com; spf=pass dkim=none dmarc=none"],
        attachments=[{"filename": "report.docx", "content": DOCX_MACRO,
                      "maintype": "application", "subtype": "vnd.openxmlformats-officedocument.wordprocessingml.document"}],
    ), ["R-ATT-003"], "OOXML 内含 vbaProject.bin，不解压只读中央目录，触发底线 65（HIGH）")

    add("M-13", "malicious", "malicious/M-13-html-attachment.eml", make_mail(
        from_name="Support", from_addr="support@login-portal.top", to_addr="employee@corp-finance.com",
        subject="账号安全验证通知",
        text="请查收附件中的安全验证页面。",
        return_path="support@login-portal.top", auth_headers=["mx.corp-finance.com; spf=pass dkim=none dmarc=none"],
        attachments=[{"filename": "secure-login.html", "content": HTML_ATTACH, "maintype": "text", "subtype": "html"}],
    ), ["R-ATT-004", "R-BAIT-001"], "HTML 附件伪装假登录页 + 诱饵词（30 分中危）")

    add("M-14", "malicious", "malicious/M-14-rtlo-filename.eml", make_mail(
        from_name="Docs", from_addr="docs@file-share.top", to_addr="employee@corp-finance.com",
        subject="发票核验",
        text="请查收附件并核验。",
        return_path="docs@file-share.top", auth_headers=["mx.corp-finance.com; spf=pass dkim=none dmarc=none"],
        attachments=[{"filename": "invoice\u202efdp.exe", "content": b"plain-content-not-mz" * 4}],
    ), ["R-ATT-005", "R-BAIT-001"], "文件名含 RTLO 双向控制字符 + 诱饵词（30 分中危）")

    add("M-15", "malicious", "malicious/M-15-combo-full.eml", make_mail(
        from_name="Finance Service", from_addr="billing@c0rp-finance.xyz", to_addr="employee@corp-finance.com",
        subject="紧急付款通知：发票核验",
        text="请立即处理以下付款事项并核验发票。",
        html='<html><body><p>请立即核验以下发票并完成付款，逾期将影响账期。</p><p><a href="https://verify-pay-portal.top/pay">https://corp-finance.com/pay</a></p></body></html>',
        reply_to="billing@external-collect.top", return_path="billing@c0rp-finance.xyz",
        auth_headers=["mx.corp-finance.com; spf=fail dkim=none dmarc=none"],
        attachments=[{"filename": "invoice.pdf", "content": PE_MZ}],
    ), ["R-AUTH-001", "R-AUTH-002", "R-DOM-001", "R-URL-001", "R-ATT-002", "R-BAIT-001"],
        "组合攻击，与 shared/examples/alert.example.json 对齐：6 条规则、权重和 145、底线 80、总分 100（HIGH）")

    add("M-16", "malicious", "malicious/M-16-combo-punycode-web.eml", make_mail(
        from_name="Helpdesk", from_addr="helpdesk@xn--crp-finance-rnj.com", to_addr="employee@corp-finance.com",
        subject="服务门户升级公告",
        html='<html><body><p>服务门户已完成升级，请通过以下链接登录并确认您的账户信息。</p><p><a href="https://bit.ly/3AbCdEf">进入服务门户</a></p><form action="https://xn--crp-finance-rnj.com/login"><input type="text" name="user"><input type="password" name="pass"></form></body></html>',
        return_path="helpdesk@xn--crp-finance-rnj.com",
        auth_headers=["mx.corp-finance.com; spf=fail dkim=none dmarc=none",
                      "relay.partner.example; spf=pass dkim=pass dmarc=pass"],
    ), ["R-AUTH-002", "R-AUTH-003", "R-DOM-003", "R-URL-003", "R-URL-004"],
        "认证失败/冲突 + Punycode 同形域 + 短链 + 密码框（105 分 HIGH）")

    add("M-17", "malicious", "malicious/M-17-combo-attachments.eml", make_mail(
        from_name="Vendor", from_addr="vendor@supply-chain.top", to_addr="employee@corp-finance.com",
        subject="工资条与账单",
        text="请查收附件中的工资条与对账文件。",
        return_path="vendor@supply-chain.top", auth_headers=["mx.corp-finance.com; spf=pass dkim=none dmarc=none"],
        attachments=[
            {"filename": "payment.pdf.exe", "content": b"plain-content" * 4},
            {"filename": "terms.docx", "content": DOCX_MACRO,
             "maintype": "application", "subtype": "vnd.openxmlformats-officedocument.wordprocessingml.document"},
        ],
    ), ["R-ATT-001", "R-ATT-003", "R-BAIT-001"], "双后缀 + 含宏 OOXML + 诱饵词，底线 65、总分 75（HIGH）")

    add("M-18", "malicious", "malicious/M-18-combo-ceo.eml", make_mail(
        from_name="财务总监", from_addr="ceo@corp-financ.com", to_addr="employee@corp-finance.com",
        subject="紧急资金安排",
        html='<html><body><p>请立即处理一笔紧急资金安排，详情请查看以下地址。</p><p><a href="https://pay-secure.top/transfer">https://corp-finance.com/transfer</a></p></body></html>',
        reply_to=None, return_path=None,
    ), ["R-AUTH-004", "R-AUTH-005", "R-DOM-002", "R-URL-001"], "高管显示名 + 退信缺失 + 编辑距离仿冒域 + 锚文本错位（90 分 HIGH）")

    # ================= 正常 10 封 =================
    add("N-01", "normal", "normal/N-01-internal-newsletter.eml", make_mail(
        from_name="人力资源部", from_addr="hr@corp-finance.com", to_addr="employee@corp-finance.com",
        subject="十二月员工活动通知",
        text="十二月员工活动定于本周五下午在园区多功能厅举行，欢迎各位同事积极参加。",
        return_path="hr@corp-finance.com", auth_headers=[PASS_AUTH],
    ), [], "内部正常通知（0 分 LOW）")

    add("N-02", "normal", "normal/N-02-marketing-tracking.eml", make_mail(
        from_name="Marketing", from_addr="marketing@corp-finance.com", to_addr="employee@corp-finance.com",
        subject="冬季客户活动报名开启",
        text="冬季客户活动现已开放报名，详情请查看活动页面。本次活动不涉及任何费用。",
        html='<html><body><p>冬季客户活动现已开放报名，详情请查看活动页面。本次活动不涉及任何费用，欢迎各位同事及客户参加。</p><p><a href="https://track.corp-finance-partner.com/click?id=123">查看活动详情</a></p></body></html>',
        return_path="marketing@corp-finance.com", auth_headers=[PASS_AUTH],
    ), [], "带追踪链接的正常营销邮件，锚文本无域名（0 分 LOW）")

    add("N-03", "normal", "normal/N-03-normal-pdf.eml", make_mail(
        from_name="Partner Bank", from_addr="statements@partner-bank.example", to_addr="employee@corp-finance.com",
        subject="Your monthly statement is ready",
        text="Dear customer, your monthly statement is attached for your reference.",
        return_path="statements@partner-bank.example", auth_headers=[PASS_AUTH],
        attachments=[{"filename": "statement.pdf", "content": PDF_MIN, "maintype": "application", "subtype": "pdf"}],
    ), [], "外部合作方正常 PDF 账单，认证通过（0 分 LOW）")

    add("N-04", "normal", "normal/N-04-normal-docx.eml", make_mail(
        from_name="行政部", from_addr="office@corp-finance.com", to_addr="employee@corp-finance.com",
        subject="员工手册更新说明",
        text="员工手册已更新至 2026 版，请下载附件查阅。",
        return_path="office@corp-finance.com", auth_headers=[PASS_AUTH],
        attachments=[{"filename": "handbook.docx", "content": DOCX_NORMAL,
                      "maintype": "application", "subtype": "vnd.openxmlformats-officedocument.wordprocessingml.document"}],
    ), [], "内部正常 .docx 附件，ZIP 目录无宏条目（0 分 LOW）")

    add("N-05", "normal", "normal/N-05-short-domain-qq.eml", make_mail(
        from_name="QQ 邮箱服务", from_addr="service@qq.com", to_addr="employee@corp-finance.com",
        subject="会议通知",
        text="本周项目例会改到周四上午十点，地点不变。",
        return_path="service@qq.com", auth_headers=[PASS_AUTH],
    ), [], "短域 qq.com 难负样本，无异常特征（0 分 LOW）")

    add("N-06", "normal", "normal/N-06-short-domain-163.eml", make_mail(
        from_name="Weekly Digest", from_addr="digest@163.com", to_addr="employee@corp-finance.com",
        subject="本周资讯摘要",
        text="本周资讯摘要已更新，点击阅读全文即可查看详细内容。",
        html='<html><body><p>本周资讯摘要已更新，点击阅读全文即可查看详细内容。摘要涵盖行业动态、技术分享与活动预告。</p><p><a href="https://www.163.com/news/12345">阅读全文</a></p></body></html>',
        return_path="digest@163.com", auth_headers=[PASS_AUTH],
    ), [], "163 正常资讯邮件，链接非短链、锚文本无域名（0 分 LOW）")

    add("N-07", "normal", "normal/N-07-internal-subdomain.eml", make_mail(
        from_name="IT 支持", from_addr="it-support@mail.corp-finance.com", to_addr="employee@corp-finance.com",
        subject="内部文档平台维护完成",
        text="内部文档平台维护已完成，欢迎恢复正常使用。",
        html='<html><body><p>内部文档平台维护已完成，欢迎恢复正常使用。如在访问过程中遇到问题，请联系 IT 支持团队。</p><p><a href="https://portal.corp-finance.com/docs">内部文档</a></p></body></html>',
        return_path="it-support@mail.corp-finance.com", auth_headers=[PASS_AUTH],
    ), [], "公司合法子域邮件与链接，受保护域豁免（0 分 LOW）")

    add("N-08", "normal", "normal/N-08-external-statement.eml", make_mail(
        from_name="Card Services", from_addr="alerts@bank-example.org", to_addr="employee@corp-finance.com",
        subject="Monthly e-statement available",
        text="Your monthly e-statement is now available. Please log in to the official portal to view it.",
        return_path="alerts@bank-example.org", auth_headers=[PASS_AUTH],
        attachments=[{"filename": "e-statement.pdf", "content": PDF_MIN, "maintype": "application", "subtype": "pdf"}],
    ), [], "外部银行正常对账单，无诱饵词与异常认证（0 分 LOW）")

    add("N-09", "normal", "normal/N-09-payroll-notice.eml", make_mail(
        from_name="人力资源部", from_addr="hr@corp-finance.com", to_addr="employee@corp-finance.com",
        subject="12月工资条已发布，请查收",
        text="12月工资条已发布，请登录内部系统查看。",
        return_path="hr@corp-finance.com", auth_headers=[PASS_AUTH],
    ), ["R-BAIT-001"], "内部工资条通知只命中诱饵词（10 分 LOW，验证低危不误报）")

    add("N-10", "normal", "normal/N-10-plain-ip-text.eml", make_mail(
        from_name="Colleague", from_addr="colleague@corp-finance.com", to_addr="employee@corp-finance.com",
        subject="会议室安排",
        text="下午三点在 3 号楼 201 开会，会议室门口显示 IP 192.168.1.20，请准时参加。",
        return_path="colleague@corp-finance.com", auth_headers=[PASS_AUTH],
    ), [], "正文纯文本提及 IP（非链接主机），不应命中 IP 直连（0 分 LOW）")

    # ================= 畸形 / 边界 2 封 =================
    if include_oversize:
        big_bytes = b"PK\x03\x04" + b"A" * (26 * 1024 * 1024)
        add("X-01", "malformed", "malformed/X-01-oversize.eml", make_mail(
            from_name="Archive", from_addr="archive@files.example", to_addr="employee@corp-finance.com",
            subject="超大附件边界样本",
            text="仅用于验证 25MB 上限：超大附件应被跳过并标记 SKIPPED_OVERSIZE，不触发附件规则、不崩溃。",
            return_path="archive@files.example", auth_headers=[PASS_AUTH],
            attachments=[{"filename": "archive.zip", "content": big_bytes, "maintype": "application", "subtype": "zip"}],
        ), None, "超过 25MB：仅拉头与正文，超大附件标 SKIPPED_OVERSIZE 且不触发 R-ATT-*", expected_override={
            "outcome": "SKIPPED_OVERSIZE",
            "risk_level": None,
            "rules": [],
            "note": "附件被跳过，不进入 indicators.attachments 与 R-ATT-* 判定；头/域/链接照常检测；崩溃数 = 0",
        })
    else:
        S.append({
            "id": "X-01", "category": "malformed", "file": "malformed/X-01-oversize.eml",
            "bytes": 0, "sha256": "", "expected": {
                "outcome": "SKIPPED_OVERSIZE", "risk_level": None, "rules": [],
                "note": "未生成（--skip-oversize）；需要时重跑生成器",
            }, "notes": "超过 25MB 边界样本（可选手工生成）",
        })

    add("X-02", "malformed", "malformed/X-02-corrupt-zip.eml", make_mail(
        from_name="Notice", from_addr="notice@files.example", to_addr="employee@corp-finance.com",
        subject="损坏压缩包边界样本",
        text="仅用于验证 ZIP 中央目录损坏时标记 FAILED(PARSE) 并隔离，不崩溃、不阻塞后续邮件。",
        return_path="notice@files.example", auth_headers=[PASS_AUTH],
        attachments=[{"filename": "broken.zip", "content": BROKEN_ZIP, "maintype": "application", "subtype": "zip"}],
    ), None, "ZIP 中央目录损坏：不解压，单封标 FAILED(PARSE) 隔离，0 崩溃", expected_override={
        "outcome": "FAILED(PARSE)",
        "risk_level": None,
        "rules": [],
        "note": "中央目录无法读取时该封转 FAILED，不命中 R-ATT-003",
    })

    # ================= 黑名单维度 2 封（R-BL-001 / R-BL-002）================
    # 两封只在 run_evaluation.py / pytest 注入的评测规则包下命中；其余 30 封的
    # 发件域与附件均不在该黑名单中，预期结果不受影响。
    add("BL-01", "malicious", "blacklist/BL-01-attachment-sha256.eml", make_mail(
        from_name="Partner Docs", from_addr="docs@partner-docs-top.example",
        to_addr="employee@corp-finance.com",
        subject="合作文件送达",
        text="请查收本次合作文件。",
        return_path="docs@partner-docs-top.example", auth_headers=[PASS_AUTH],
        attachments=[{"filename": "agreement.pdf", "content": BL_MARKER,
                      "maintype": "application", "subtype": "pdf"}],
    ), ["R-BL-001"], "附件 SHA256 精确命中平台黑名单（仅注入 blacklists.attachment_sha256 后命中）")

    add("BL-02", "malicious", "blacklist/BL-02-sender-domain.eml", make_mail(
        from_name="Partner Notices", from_addr=f"notify@{BL_SENDER_DOMAIN}",
        to_addr="employee@corp-finance.com",
        subject="合作通知",
        text="请查收本次合作通知。",
        return_path=f"notify@{BL_SENDER_DOMAIN}", auth_headers=[PASS_AUTH],
    ), ["R-BL-002"], "发件注册域精确命中平台黑名单（仅注入 blacklists.sender_domains 后命中）")

    return S


def write_samples(samples: list[dict]) -> dict:
    manifest_samples = []
    for s in samples:
        raw = s.get("_raw")
        if raw is not None:
            path = OUT_DIR / s["file"]
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
        manifest_samples.append({k: v for k, v in s.items() if not k.startswith("_")})
    counts = {
        "malicious": sum(1 for x in manifest_samples if x["category"] == "malicious"),
        "normal": sum(1 for x in manifest_samples if x["category"] == "normal"),
        "malformed": sum(1 for x in manifest_samples if x["category"] == "malformed"),
    }
    manifest = {
        "schema_version": "1.0",
        "rules_version": load_rules().get("version", "v1.0.0"),
        "generated_at": datetime.now(TZ).isoformat(timespec="seconds"),
        "notes": (
            "由 sandbox-eval/generate_dataset.py 生成；预期规则与分数按 shared/rules.json v1.0.0 权重/底线计算；"
            "BL-01 / BL-02 需 run_evaluation.py 注入的评测用 blacklists 才命中（shared/rules.json 默认 blacklists 为空表）；"
            "样本 .eml 不提交 Git。"
        ),
        "blacklists": {
            "sender_domains": [BL_SENDER_DOMAIN],
            "attachment_sha256": [BL_ATTACHMENT_SHA256],
        },
        "counts": {**counts, "total": len(manifest_samples)},
        "samples": manifest_samples,
    }
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    (OUT_DIR / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return manifest


def check_manifest(rules_pkg: dict) -> dict:
    manifest = json.loads((OUT_DIR / "manifest.json").read_text(encoding="utf-8"))
    counts = manifest["counts"]
    assert counts["malicious"] >= 18 and counts["normal"] >= 10 and counts["malformed"] >= 2, counts
    assert counts["total"] >= 30, counts
    for sample in manifest["samples"]:
        exp = sample["expected"]
        if sample["category"] == "malformed":
            assert "outcome" in exp, sample["id"]
            continue
        recalc = expected_for(exp["rules"], rules_pkg)
        for key in ("sum_weights", "override_floor", "risk_score", "risk_level"):
            assert exp[key] == recalc[key], f"{sample['id']} {key}: {exp[key]} != {recalc[key]}"
        if sample["category"] == "malicious":
            assert exp["risk_level"] in ("MEDIUM", "HIGH"), sample["id"]
        if sample["category"] == "normal":
            assert exp["risk_level"] == "LOW", sample["id"]
        path = OUT_DIR / sample["file"]
        if path.exists():
            assert hashlib.sha256(path.read_bytes()).hexdigest() == sample["sha256"], sample["id"]
    # 恶意样本规则覆盖：四类攻击各至少 3 封，黑名单维度各至少 1 封
    malicious = [x for x in manifest["samples"] if x["category"] == "malicious"]

    def count_with(prefix: str) -> int:
        return sum(1 for x in malicious if any(r.startswith(prefix) for r in x["expected"]["rules"]))

    assert count_with("R-AUTH") >= 3 and count_with("R-DOM") >= 3 and count_with("R-URL") >= 3 and count_with("R-ATT") >= 3
    assert count_with("R-BL-001") >= 1 and count_with("R-BL-002") >= 1, "缺少黑名单规则样本（BL-01 / BL-02）"
    # 规则覆盖 21/21：manifest 预期规则合集必须包含规则包里的每一条
    covered = {r for x in manifest["samples"] for r in (x["expected"].get("rules") or [])}
    all_ids = [r["id"] for r in rules_pkg["rules"]]
    missing = [rid for rid in all_ids if rid not in covered]
    assert missing == [], f"manifest 未覆盖的规则: {missing}"
    # 黑名单只能影响 BL-* 样本，既有 30 封的预期不得被黑名单污染
    for x in manifest["samples"]:
        if x["id"].startswith("BL-"):
            continue
        assert not any(r.startswith("R-BL-") for r in (x["expected"].get("rules") or [])), x["id"]
    return manifest


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="仅校验已有 manifest 与样本")
    ap.add_argument("--skip-oversize", action="store_true", help="跳过 26MB 超大样本")
    args = ap.parse_args()
    rules_pkg = load_rules()
    if args.check:
        manifest = check_manifest(rules_pkg)
        print(f"评测集校验通过：{manifest['counts']['total']} 封（恶意 {manifest['counts']['malicious']} / 正常 {manifest['counts']['normal']} / 畸形 {manifest['counts']['malformed']}），预期分数与规则包一致")
        return 0
    samples = build_samples(rules_pkg, include_oversize=not args.skip_oversize)
    manifest = write_samples(samples)
    manifest = check_manifest(rules_pkg)
    print(f"已生成 {manifest['counts']['total']} 封评测样本到 {OUT_DIR}")
    print(f"恶意 {manifest['counts']['malicious']} 封 / 正常 {manifest['counts']['normal']} 封 / 畸形 {manifest['counts']['malformed']} 封")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
