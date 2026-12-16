"""邮件静态解析：只解析、不执行、不下载、不解压落盘。

输出仅在内存中使用；正文、主题、真实邮箱、原始附件与原始文件名不得写入本地库或日志。
"""
from __future__ import annotations

import email
import email.policy
import hashlib
import io
import re
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from email.utils import getaddresses, parsedate_to_datetime
from typing import Any

from bs4 import BeautifulSoup

from .domains import HostInfo, domain_in_text, host_from_url, parse_host

MAX_MAIL_BYTES = 25 * 1024 * 1024
MAX_MIME_DEPTH = 10
MAX_ATTACHMENTS = 20

DANGEROUS_EXTS_DEFAULT = {
    "exe", "scr", "bat", "cmd", "com", "pif", "js", "jse", "vbs", "vbe", "jar", "msi",
    "ps1", "hta", "lnk", "reg", "wsf", "iso", "img",
}
ZIP_EXTS_DEFAULT = {"zip", "docx", "xlsx", "pptx", "odt", "ods", "odp", "jar"}
ZIP_SUSPICIOUS_NAMES_DEFAULT = {"vbaproject.bin"}
ZIP_SUSPICIOUS_EXTS_DEFAULT = {"exe", "js", "vbs", "bat", "cmd", "scr", "ps1"}
DOC_EXTS_DEFAULT = {
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "csv", "rtf", "odt",
    "jpg", "jpeg", "png", "gif", "webp", "bmp",
}
HTML_SVG_EXTS = {"html", "htm", "svg"}
BIDI_CONTROLS = {
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2066", "\u2067", "\u2068", "\u2069", "\u200e", "\u200f",
}
AUTH_ALOUD = {"pass", "fail", "softfail", "neutral", "none", "temperror", "permerror", "unknown"}
AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE)
URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
_EXEC_MAGIC = ("PE_EXECUTABLE(MZ)", "ELF", "MACHO", "SCRIPT_SHEBANG")


class ParseError(Exception):
    """邮件无法解析（畸形、ZIP 目录损坏、超出限额等）。"""

    def __init__(self, message: str, code: str = "PARSE"):
        super().__init__(message)
        self.code = code


@dataclass
class AttachmentInfo:
    filename: str
    ext_declared: str
    ext_last: str
    size_bytes: int
    sha256: str
    magic_family: str
    double_ext: bool = False
    zip_suspicious_entry: bool = False
    zip_suspicious_name: str | None = None
    skipped_oversize: bool = False
    content: bytes = field(default=b"", repr=False, compare=False)


@dataclass
class Anchor:
    text: str
    href: str
    has_img: bool = False
    href_info: HostInfo | None = None


@dataclass
class AuthResults:
    header_count: int = 0
    top: dict[str, str] = field(default_factory=dict)
    header_conflict: bool = False
    per_header: list[dict[str, str]] = field(default_factory=list)

    def get(self, mech: str) -> str:
        return self.top.get(mech, "none")


@dataclass
class ParsedMail:
    raw_size: int
    from_display: str
    from_addr: str
    from_host: HostInfo
    from_registered: str
    reply_to_addr: str | None
    reply_host: HostInfo | None
    reply_registered: str | None
    return_path_addr: str | None
    return_path_dsn: bool
    return_path_registered: str | None
    auth: AuthResults
    received_hops: int
    subject: str
    subject_length: int
    text: str
    html: str
    visible_text: str
    anchors: list[Anchor]
    urls: list[str]
    link_count: int
    has_password_input: bool
    attachments: list[AttachmentInfo]
    skipped_oversize_count: int
    message_id: str | None
    received_hour: str
    has_malformed_header: bool = False


def _decode_bytes(data: bytes, charset: str | None) -> str:
    for enc in (charset, "utf-8", "gb18030", "latin-1"):
        if not enc:
            continue
        try:
            return data.decode(enc, errors="strict")
        except Exception:
            continue
    return data.decode("utf-8", errors="replace")


def _clean_filename(name: str | None) -> str:
    if not name:
        return ""
    return str(name).replace("\x00", "")


def split_extension(filename: str) -> tuple[str, str]:
    """返回 (带点扩展名, 小写最后扩展名)；无扩展名返回 ('', '')。"""
    name = (filename or "").strip()
    if not name:
        return "", ""
    base = name.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    if "." not in base:
        return "", ""
    last = base.rsplit(".", 1)[-1]
    if last == "":
        return ".", ""
    return "." + last.lower(), last.lower()


def classify_magic(data: bytes) -> str:
    head = data[:64]
    if head.startswith(b"MZ"):
        return "PE_EXECUTABLE(MZ)"
    if head.startswith(b"\x7fELF"):
        return "ELF"
    if head[:4] in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return "MACHO"
    if head.startswith(b"#!"):
        return "SCRIPT_SHEBANG"
    if head.startswith(b"%PDF"):
        return "PDF"
    if head[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        return "ZIP_OOXML"
    if (head.startswith(b"\x89PNG\r\n\x1a\n") or head.startswith(b"\xff\xd8\xff")
            or head[:6] in (b"GIF87a", b"GIF89a") or head[:4] == b"RIFF" and head[8:12] == b"WEBP"
            or head.startswith(b"BM")):
        return "IMAGE"
    low = head.lstrip(b"\xef\xbb\xbf \t\r\n").lower()
    if low.startswith(b"<!doctype html") or low.startswith(b"<html"):
        return "HTML"
    if low.startswith(b"<svg"):
        return "SVG"
    if not head:
        return "UNKNOWN"
    # 粗略判断文本
    sample = head[:32]
    printable = sum(1 for b in sample if b in (9, 10, 13) or 32 <= b < 127 or b >= 128)
    if printable >= len(sample) * 0.9:
        return "TEXT"
    return "OTHER"


def _extract_auth(headers: list[str]) -> AuthResults:
    res = AuthResults(header_count=len(headers))
    all_mechs: dict[str, set[str]] = {"spf": set(), "dkim": set(), "dmarc": set()}
    for idx, raw in enumerate(headers):
        found: dict[str, str] = {}
        for mech, val in AUTH_RE.findall(raw or ""):
            mech_l = mech.lower()
            val_l = val.lower()
            if mech_l in found:
                continue
            found[mech_l] = val_l if val_l in AUTH_ALOUD else "unknown"
            all_mechs[mech_l].add(val_l)
        res.per_header.append(found)
        if idx == 0:
            res.top = found
    for mech in ("spf", "dkim", "dmarc"):
        res.top.setdefault(mech, "none")
        # 只有少于 2 条头时不存在"互相冲突"
    if len(headers) >= 2:
        res.header_conflict = any({"pass", "fail"} <= all_mechs[m] for m in ("spf", "dkim", "dmarc"))
    return res


def _parse_html(html: str) -> tuple[list[Anchor], str, bool]:
    soup = BeautifulSoup(html, "html.parser")
    anchors: list[Anchor] = []
    for a in soup.find_all("a", href=True):
        href = str(a.get("href") or "").strip()
        text = a.get_text(" ", strip=True)
        has_img = a.find("img") is not None
        anchors.append(Anchor(text=text, href=href, has_img=has_img, href_info=host_from_url(href)))
    # 密码输入框（属性顺序不敏感、大小写不敏感）
    has_password = False
    for inp in soup.find_all("input"):
        t = inp.get("type")
        if isinstance(t, list):
            t = " ".join(t)
        if t and str(t).strip().lower() == "password":
            has_password = True
            break
    for tag in soup(["script", "style"]):
        tag.decompose()
    visible = soup.get_text(" ", strip=True)
    return anchors, visible, has_password


def _valid_visible_len(visible: str) -> int:
    return len(re.sub(r"\s+", "", visible or ""))


def _truncate_url(url: str) -> str:
    return url.rstrip(".,;:!?)]}>\"'")


def _received_hour(date_header: str | None) -> str:
    tz8 = timezone(timedelta(hours=8))
    dt: datetime | None = None
    if date_header:
        try:
            dt = parsedate_to_datetime(date_header)
        except Exception:
            dt = None
    if dt is None:
        dt = datetime.now(timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    dt = dt.astimezone(tz8).replace(minute=0, second=0, microsecond=0)
    return dt.isoformat(timespec="seconds")


def _attachment_from_part(part: Any, raw_limit_exceeded: bool) -> AttachmentInfo:
    filename = _clean_filename(part.get_filename())
    try:
        content = part.get_payload(decode=True) or b""
    except Exception as exc:  # 畸形 MIME
        raise ParseError(f"attachment decode failed: {exc}", "PARSE") from exc
    ext_declared, ext_last = split_extension(filename)
    size = len(content)
    sha = hashlib.sha256(content).hexdigest()
    magic = classify_magic(content)
    skipped = raw_limit_exceeded
    att = AttachmentInfo(
        filename=filename,
        ext_declared=ext_declared,
        ext_last=ext_last,
        size_bytes=size,
        sha256=sha,
        magic_family=magic,
        skipped_oversize=skipped,
        content=b"" if skipped else content,
    )
    if skipped:
        return att
    # 文件名双后缀（默认危险扩展名表；规则引擎会用当前规则包重算）
    base = filename.strip()
    segments = base.split(".")
    if len(segments) >= 3 and segments[-1].lower() in DANGEROUS_EXTS_DEFAULT and segments[-2] != "":
        att.double_ext = True
    # ZIP / OOXML：只读中央目录，不解压
    if magic == "ZIP_OOXML" or ext_last in ZIP_EXTS_DEFAULT:
        try:
            with zipfile.ZipFile(io.BytesIO(content)) as zf:
                names = zf.namelist()
        except Exception as exc:
            raise ParseError(f"ZIP 中央目录损坏或无法读取: {exc}", "ZIP_CORRUPT") from exc
        for name in names:
            base_name = name.replace("\\", "/").rsplit("/", 1)[-1]
            lower_name = base_name.lower()
            last = lower_name.rsplit(".", 1)[-1] if "." in lower_name else ""
            if lower_name in ZIP_SUSPICIOUS_NAMES_DEFAULT or last in ZIP_SUSPICIOUS_EXTS_DEFAULT:
                att.zip_suspicious_entry = True
                att.zip_suspicious_name = att.zip_suspicious_name or base_name
                break
    return att


def parse_mail(raw: bytes) -> ParsedMail:
    """解析 raw email bytes。异常时抛出 ParseError。"""
    if not raw:
        raise ParseError("empty mail", "PARSE")
    raw_limit_exceeded = len(raw) > MAX_MAIL_BYTES
    try:
        msg = email.message_from_bytes(raw, policy=email.policy.default)
    except Exception as exc:
        raise ParseError(f"header parse failed: {exc}", "PARSE") from exc

    # MIME 深度检查
    def depth_of(part: Any, depth: int = 1) -> int:
        if depth > MAX_MIME_DEPTH:
            raise ParseError("MIME depth exceeds 10", "PARSE")
        best = depth
        if part.is_multipart():
            for child in part.get_payload() or []:
                if isinstance(child, email.message.Message):
                    best = max(best, depth_of(child, depth + 1))
        return best

    try:
        depth_of(msg)
    except ParseError:
        raise
    except Exception as exc:
        raise ParseError(f"MIME structure invalid: {exc}", "PARSE") from exc

    def hdr(name: str) -> str:
        try:
            vals = msg.get_all(name) or []
            return str(vals[0]) if vals else ""
        except Exception:
            return ""

    from_raw = hdr("From")
    from_pairs = getaddresses([from_raw]) if from_raw else []
    if from_pairs:
        from_display, from_addr = from_pairs[0][0], from_pairs[0][1]
    else:
        from_display, from_addr = "", ""
    from_display = from_display.strip()
    from_addr = from_addr.strip()
    from_host_name = from_addr.rsplit("@", 1)[-1] if "@" in from_addr else ""
    from_host = parse_host(from_host_name)
    from_registered = from_host.registered

    reply_raw = hdr("Reply-To")
    reply_to_addr = None
    reply_host: HostInfo | None = None
    reply_registered: str | None = None
    if reply_raw.strip():
        pairs = getaddresses([reply_raw])
        addr = pairs[0][1] if pairs else ""
        if addr and "@" in addr:
            reply_to_addr = addr.strip()
            reply_host = parse_host(addr.rsplit("@", 1)[-1])
            reply_registered = reply_host.registered or None

    has_return_path = msg.get("Return-Path") is not None
    return_path_addr: str | None = None
    return_path_dsn = False
    return_path_registered: str | None = None
    if has_return_path:
        rp_raw = hdr("Return-Path").strip()
        if rp_raw in ("<>", ""):
            return_path_dsn = rp_raw == "<>"
        else:
            pairs = getaddresses([rp_raw])
            addr = pairs[0][1] if pairs else ""
            addr = addr.strip()
            if addr in ("", "<>"):
                return_path_dsn = rp_raw == "<>"
            elif "@" in addr:
                return_path_addr = addr
                return_path_registered = parse_host(addr.rsplit("@", 1)[-1]).registered or None
            else:
                # 非标准 Return-Path 值，按缺失处理
                return_path_addr = None

    auth_headers = [str(x) for x in (msg.get_all("Authentication-Results") or [])]
    auth = _extract_auth(auth_headers)
    received_hops = min(len(msg.get_all("Received") or []), 50)

    subject_raw = msg.get("Subject")
    subject = str(subject_raw) if subject_raw is not None else ""

    text_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[AttachmentInfo] = []
    skipped_oversize_count = 0

    try:
        for part in msg.walk():
            if part.is_multipart():
                continue
            disp = (part.get_content_disposition() or "").lower()
            filename = _clean_filename(part.get_filename())
            ctype = (part.get_content_type() or "").lower()
            is_text_body = not filename and disp != "attachment" and ctype in ("text/plain", "text/html")
            if is_text_body:
                try:
                    payload = part.get_payload(decode=True)
                except Exception:
                    payload = None
                if payload is None:
                    try:
                        payload = str(part.get_content()).encode("utf-8", errors="replace")
                    except Exception:
                        payload = b""
                charset = part.get_content_charset()
                decoded = _decode_bytes(payload, charset)
                if ctype == "text/plain":
                    text_parts.append(decoded)
                else:
                    html_parts.append(decoded)
            elif filename or disp == "attachment":
                if len(attachments) >= MAX_ATTACHMENTS:
                    continue
                att = _attachment_from_part(part, raw_limit_exceeded)
                if att.skipped_oversize:
                    skipped_oversize_count += 1
                attachments.append(att)
    except ParseError:
        raise
    except Exception as exc:
        raise ParseError(f"MIME body parse failed: {exc}", "PARSE") from exc

    text = "\n".join(text_parts)
    html = "\n".join(html_parts)
    anchors: list[Anchor] = []
    visible_text = ""
    has_password = False
    if html:
        anchors, visible_text, has_password = _parse_html(html)

    urls: list[str] = []
    seen: set[str] = set()

    def add_url(u: str) -> None:
        u = _truncate_url(u)
        if u and u.lower().startswith(("http://", "https://")) and u not in seen:
            seen.add(u)
            urls.append(u)

    for a in anchors:
        if a.href.lower().startswith(("http://", "https://")):
            add_url(a.href)
    for source in (text, visible_text):
        if source:
            for m in URL_RE.findall(source):
                add_url(m)

    # 仅保留文件名与元数据，原始正文/文件名仅在内存对象中，不序列化
    return ParsedMail(
        raw_size=len(raw),
        from_display=from_display,
        from_addr=from_addr,
        from_host=from_host,
        from_registered=from_registered,
        reply_to_addr=reply_to_addr,
        reply_host=reply_host,
        reply_registered=reply_registered,
        return_path_addr=return_path_addr,
        return_path_dsn=return_path_dsn,
        return_path_registered=return_path_registered,
        auth=auth,
        received_hops=received_hops,
        subject=subject,
        subject_length=len(subject),
        text=text,
        html=html,
        visible_text=visible_text,
        anchors=anchors,
        urls=urls,
        link_count=len(urls),
        has_password_input=has_password,
        attachments=attachments,
        skipped_oversize_count=skipped_oversize_count,
        message_id=(str(msg.get("Message-ID")) if msg.get("Message-ID") else None),
        received_hour=_received_hour(str(msg.get("Date")) if msg.get("Date") else None),
        has_malformed_header=False,
    )


def html_visible_len(visible_text: str) -> int:
    return _valid_visible_len(visible_text)


def anchor_text_domain(text: str) -> str | None:
    return domain_in_text(text)
