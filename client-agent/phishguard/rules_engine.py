"""5 维 21 条白盒规则引擎（纯确定性，可复核）。"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .domains import (
    HostInfo,
    decode_idna,
    domain_in_text,
    host_from_url,
    levenshtein,
    norm_sld,
    parse_host,
)
from .parser import ParsedMail, html_visible_len

DIMENSIONS = ["identity_auth", "lookalike_domain", "phishing_url", "attachment_magic", "blacklist_bait"]
DIM_INDEX = {d: i for i, d in enumerate(DIMENSIONS)}
DEFAULT_RULES_PATH = Path(__file__).resolve().parents[2] / "shared" / "rules.json"


def load_rules(path: str | Path | None = None) -> dict:
    p = Path(path) if path else DEFAULT_RULES_PATH
    return json.loads(p.read_text(encoding="utf-8"))


@dataclass
class VerdictResult:
    evidences: list[dict] = field(default_factory=list)
    sum_weights: int = 0
    override_floor: int = 0
    risk_score: int = 0
    risk_level: str = "LOW"
    subject_bait_tags: list[str] = field(default_factory=list)
    suspicious_url_domains: list[str] = field(default_factory=list)
    attachments: list[dict] = field(default_factory=list)
    link_count: int = 0

    @property
    def rule_ids(self) -> list[str]:
        return [e["rule_id"] for e in self.evidences]


def _codepoint_to_char(cp: str) -> str | None:
    if not cp:
        return None
    s = cp.upper().replace("U+", "")
    try:
        return chr(int(s, 16))
    except ValueError:
        return None


def _valid_domain(dom: str) -> bool:
    if not dom:
        return False
    host = parse_host(dom)
    return bool(host.registered and not host.is_ip)


def evaluate(parsed: ParsedMail, rules_pkg: dict) -> VerdictResult:
    rules = {r["id"]: r for r in rules_pkg.get("rules", []) if r.get("enabled", True)}
    blacklists = rules_pkg.get("blacklists", {}) or {}
    protected_hosts = [parse_host(d) for d in blacklists.get("protected_domains", []) if d]
    protected_regs = {h.registered for h in protected_hosts if h.registered}
    black_sender = {d.lower() for d in blacklists.get("sender_domains", []) if d}
    black_sha = {s.lower() for s in blacklists.get("attachment_sha256", []) if s}

    sender_host = parsed.from_host
    sender_reg = parsed.from_registered
    sender_domain = sender_reg or sender_host.raw or "unknown"
    sender_protected = bool(sender_reg and sender_reg in protected_regs)

    evidences: list[dict] = []
    suspicious_domains: list[str] = []
    bait_tags: list[str] = []

    def add(rule_id: str, summary: str) -> None:
        rule = rules.get(rule_id)
        if not rule:
            return
        if any(e["rule_id"] == rule_id for e in evidences):
            return
        ev = {
            "rule_id": rule_id,
            "dimension": rule["dimension"],
            "weight": rule["weight"],
            "summary": summary[:120],
        }
        if rule.get("floor") is not None:
            ev["override_floor"] = rule["floor"]
        evidences.append(ev)

    def params(rule_id: str) -> dict:
        return (rules.get(rule_id, {}).get("params") or {}) if rules.get(rule_id) else {}

    # ---------------- 维度一：身份与认证对齐 ----------------
    # R-AUTH-001 回复域名与发件域不一致
    if "R-AUTH-001" in rules:
        if parsed.reply_to_addr and parsed.reply_registered and sender_reg and parsed.reply_registered != sender_reg:
            if not (parsed.reply_registered in protected_regs and sender_reg in protected_regs):
                add("R-AUTH-001", f"回复域 {parsed.reply_registered} 与发件域 {sender_domain} 不一致")

    # R-AUTH-002 认证结果失败
    if "R-AUTH-002" in rules and parsed.auth.header_count > 0:
        fail_values = set(params("R-AUTH-002").get("fail_values") or ["fail"])
        failed = [m for m in ("spf", "dkim", "dmarc") if parsed.auth.top.get(m) in fail_values]
        if failed:
            add("R-AUTH-002", f"可信认证头检测到 {'、'.join(failed)} 失败")

    # R-AUTH-003 认证结果头冲突
    if "R-AUTH-003" in rules and parsed.auth.header_count >= 2 and parsed.auth.header_conflict:
        add("R-AUTH-003", f"发现 {parsed.auth.header_count} 条互相冲突的认证结果头")

    # R-AUTH-004 显示名冒充品牌或高管
    if "R-AUTH-004" in rules and parsed.from_display and not sender_protected:
        name_l = parsed.from_display.lower()
        name_norm = norm_sld(parsed.from_display)
        brand_hit = False
        for ph in protected_hosts:
            if not ph.sld:
                continue
            if ph.sld.lower() in name_l or norm_sld(ph.sld) in name_norm:
                brand_hit = True
                break
        keywords = params("R-AUTH-004").get("executive_keywords") or []
        kw_hit = any(str(k).lower() in name_l for k in keywords if k)
        if brand_hit or kw_hit:
            add("R-AUTH-004", f"显示名含受保护品牌/高管称谓，发件域 {sender_domain} 为外部域")

    # R-AUTH-005 退信地址缺失或不一致
    if "R-AUTH-005" in rules and not parsed.return_path_dsn:
        missing = parsed.return_path_addr is None
        mismatch = bool(parsed.return_path_registered and sender_reg and parsed.return_path_registered != sender_reg)
        if missing or mismatch:
            add("R-AUTH-005", f"退信地址缺失或与发件域 {sender_domain} 不一致")

    # ---------------- 维度二：形近仿冒域名 ----------------
    sender_sld_norm = norm_sld(sender_host.sld) if sender_host.sld else ""
    sender_sld_raw = sender_host.sld or ""

    # R-DOM-001 同主体异后缀
    if "R-DOM-001" in rules and not sender_protected and sender_host.sld:
        for ph in protected_hosts:
            if not ph.sld:
                continue
            if sender_sld_norm == norm_sld(ph.sld) and sender_host.suffix != ph.suffix:
                add("R-DOM-001", f"发件域 {sender_domain} 主体与保护域 {ph.registered} 一致但后缀不同")
                break

    # R-DOM-002 编辑距离仿冒
    if "R-DOM-002" in rules and not sender_protected and sender_sld_norm:
        p = params("R-DOM-002")
        min_len = int(p.get("min_sld_length", 5))
        min_d = int(p.get("min_distance", 1))
        max_d = int(p.get("max_distance", 2))
        if len(sender_sld_norm) >= min_len:
            best: tuple[int, HostInfo] | None = None
            for ph in protected_hosts:
                if not ph.sld:
                    continue
                d = levenshtein(sender_sld_norm, norm_sld(ph.sld))
                if min_d <= d <= max_d and (best is None or d < best[0]):
                    best = (d, ph)
            if best:
                d, ph = best
                add("R-DOM-002", f"发件域主体 {sender_sld_raw} 与保护域 {ph.registered} 编辑距离为 {d}")

    # R-DOM-003 Punycode 同形域名
    if "R-DOM-003" in rules:
        labels = (sender_host.raw or "").split(".")
        if any(lbl.lower().startswith("xn--") for lbl in labels) and sender_host.sld:
            decoded = decode_idna(sender_host.sld)
            nd = norm_sld(decoded)
            p = params("R-DOM-003")
            max_d = int(p.get("max_distance", 1))
            for ph in protected_hosts:
                if not ph.sld:
                    continue
                pn = norm_sld(ph.sld)
                if nd == pn or levenshtein(nd, pn) <= max_d:
                    add("R-DOM-003", f"Punycode 域名 {sender_domain} 解码后与保护域 {ph.registered} 近似")
                    break

    # ---------------- 维度三：链接与 HTML 欺骗 ----------------
    shorteners = {str(d).lower() for d in (params("R-URL-003").get("shortener_domains") or [])}
    min_visible = int(params("R-URL-005").get("min_visible_text_chars", 20))

    def add_suspicious(dom: str | None) -> None:
        if dom and _valid_domain(dom) and dom not in suspicious_domains and len(suspicious_domains) < 50:
            suspicious_domains.append(dom)

    # R-URL-001 锚文本域名错位
    if "R-URL-001" in rules:
        for a in parsed.anchors:
            if not a.href.lower().startswith(("http://", "https://")):
                continue
            anchor_dom = domain_in_text(a.text)
            if not anchor_dom:
                continue
            info = a.href_info or host_from_url(a.href)
            if info is None:
                continue
            href_dom = info.registered or info.raw
            if not href_dom or anchor_dom == href_dom:
                continue
            add("R-URL-001", f"锚文本域名 {anchor_dom} 与真实跳转域 {href_dom} 不一致")
            add_suspicious(info.registered)

    # R-URL-002 IP 直连 URL
    if "R-URL-002" in rules:
        for u in parsed.urls:
            info = host_from_url(u)
            if info and info.is_ip:
                add("R-URL-002", f"链接直接使用 IP 地址 {info.raw}")

    # R-URL-003 已知短链域名
    if "R-URL-003" in rules and shorteners:
        for u in parsed.urls:
            info = host_from_url(u)
            if info and info.registered and info.registered.lower() in shorteners:
                add("R-URL-003", f"链接使用短链域名 {info.registered}")
                add_suspicious(info.registered)

    # R-URL-004 HTML 密码输入框
    if "R-URL-004" in rules and parsed.has_password_input:
        add("R-URL-004", "HTML 正文含密码输入框表单")

    # R-URL-005 纯图外链
    if "R-URL-005" in rules and parsed.html:
        if html_visible_len(parsed.visible_text) < min_visible:
            for a in parsed.anchors:
                if not a.has_img:
                    continue
                if not a.href.lower().startswith(("http://", "https://")):
                    continue
                info = a.href_info or host_from_url(a.href)
                add("R-URL-005", "正文有效文本不足 20 字，大图被外部链接包裹")
                if info:
                    add_suspicious(info.registered)
                break

    # ---------------- 维度四：附件魔数家族 ----------------
    att_p001 = params("R-ATT-001")
    dangerous_exts = {str(e).lower().lstrip(".") for e in (att_p001.get("dangerous_extensions") or [])}
    doc_exts = {str(e).lower().lstrip(".") for e in (params("R-ATT-002").get("document_extensions") or [])}
    exec_magics = set(params("R-ATT-002").get("executable_magic_families") or [])
    zip_exts = {str(e).lower().lstrip(".") for e in (params("R-ATT-003").get("zip_extensions") or [])}
    zip_bad_names = {str(e).lower() for e in (params("R-ATT-003").get("suspicious_entries") or [])}
    zip_bad_exts = {str(e).lower().lstrip(".") for e in (params("R-ATT-003").get("suspicious_extensions") or [])}
    html_exts = {str(e).lower().lstrip(".") for e in (params("R-ATT-004").get("extensions") or ["html", "htm", "svg"])}
    bidi_chars = {c for c in (_codepoint_to_char(x) for x in (params("R-ATT-005").get("bidi_control_codepoints") or [])) if c}
    max_ext_len = int(params("R-ATT-005").get("max_extension_length", 10))

    def double_ext_of(att) -> bool:
        base = (att.filename or "").strip()
        segs = base.split(".")
        return len(segs) >= 3 and segs[-2] != "" and segs[-1].lower() in dangerous_exts

    att_payload: list[dict] = []
    for att in parsed.attachments:
        if att.skipped_oversize:
            continue
        att_payload.append({
            "ext_declared": (att.ext_declared or "")[:20],
            "magic_family": att.magic_family,
            "double_ext": double_ext_of(att),
            "zip_suspicious_entry": bool(att.zip_suspicious_entry),
            "size_bytes": min(att.size_bytes, 26214400),
            "sha256": att.sha256,
        })
        base = att.filename or ""
        # R-ATT-001 双后缀伪装
        if "R-ATT-001" in rules and double_ext_of(att):
            add("R-ATT-001", f"附件 {att.ext_declared or '.' + att.ext_last} 为双后缀伪装")
        # R-ATT-002 可执行魔数伪装文档
        if "R-ATT-002" in rules and att.ext_last in doc_exts and att.magic_family in exec_magics:
            add("R-ATT-002", f"附件声明为 {att.ext_declared}，实际文件头魔数为 {att.magic_family}（触发底线 80）")
        # R-ATT-003 ZIP/OOXML 可疑条目
        if "R-ATT-003" in rules and (att.magic_family == "ZIP_OOXML" or att.ext_last in zip_exts):
            entry = att.zip_suspicious_name
            if not entry and att.zip_suspicious_entry:
                entry = "vbaProject.bin"
            if not entry:
                # 依据当前规则参数再校验（防止 parser 默认词表与规则包不一致）
                try:
                    import io
                    import zipfile as _zf
                    with _zf.ZipFile(io.BytesIO(att.content)) as z:
                        for n in z.namelist():
                            bn = n.replace("\\", "/").rsplit("/", 1)[-1]
                            l = bn.lower()
                            last = l.rsplit(".", 1)[-1] if "." in l else ""
                            if l in zip_bad_names or last in zip_bad_exts:
                                entry = bn
                                break
                except Exception:
                    entry = None
            if entry:
                add("R-ATT-003", f"压缩/Office 附件包含可疑条目 {entry}（触发底线 65）")
        # R-ATT-004 HTML / SVG 伪装
        if "R-ATT-004" in rules:
            if att.ext_last in html_exts or att.magic_family in ("HTML", "SVG"):
                add("R-ATT-004", f"附件 {att.ext_declared} 为 HTML/SVG 类型（常见假登录页）")
        # R-ATT-005 文件名控制字符或异常扩展名
        if "R-ATT-005" in rules:
            has_bidi = any(c in base for c in bidi_chars)
            trailing_bad = base != base.strip() or base.rstrip().endswith(".")
            empty_ext = base.endswith(".") or att.ext_declared == "."
            long_ext = bool(att.ext_last) and len(att.ext_last) > max_ext_len
            if has_bidi or trailing_bad or empty_ext or long_ext:
                add("R-ATT-005", "附件文件名含控制字符或异常扩展名伪装")

    # ---------------- 维度五：黑名单与诱饵内容 ----------------
    if "R-BL-001" in rules:
        for att in parsed.attachments:
            if att.skipped_oversize:
                continue
            if att.sha256.lower() in black_sha:
                add("R-BL-001", "附件 SHA256 命中平台黑名单")
                break
    if "R-BL-002" in rules and sender_reg and sender_reg.lower() in black_sender:
        add("R-BL-002", f"发件域 {sender_domain} 命中平台黑名单")

    if "R-BAIT-001" in rules:
        cats: dict[str, list] = params("R-BAIT-001").get("bait_categories") or {}
        haystack = "\n".join([parsed.subject or "", parsed.text or "", parsed.visible_text or ""]).lower()
        for cat, words in cats.items():
            for w in words or []:
                if str(w).lower() in haystack:
                    bait_tags.append(cat)
                    break
        if bait_tags:
            add("R-BAIT-001", f"命中诱饵类别 {'、'.join(bait_tags)}（共 {len(bait_tags)} 类）")

    # 排序：维度顺序 → 规则编号
    evidences.sort(key=lambda e: (DIM_INDEX.get(e["dimension"], 99), e["rule_id"]))
    sum_w = sum(int(e["weight"]) for e in evidences)
    floor = max([int(e.get("override_floor", 0)) for e in evidences] or [0])
    score = min(100, max(sum_w, floor))
    level = "LOW" if score <= 29 else ("MEDIUM" if score <= 64 else "HIGH")

    return VerdictResult(
        evidences=evidences,
        sum_weights=sum_w,
        override_floor=floor,
        risk_score=score,
        risk_level=level,
        subject_bait_tags=bait_tags,
        suspicious_url_domains=suspicious_domains,
        attachments=att_payload,
        link_count=min(parsed.link_count, 10000),
    )
