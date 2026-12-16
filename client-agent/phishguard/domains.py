"""域名解析、规范化与 TR39 同形字骨架折叠。"""
from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import urlsplit

import tldextract
from confusable_homoglyphs import confusables

_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

# 常见跨脚本同形字兜底映射（在 confusable_homoglyphs 数据缺失时仍可工作）
_FALLBACK_HOMOGLYPHS = {
    "а": "a", "в": "b", "е": "e", "к": "k", "м": "m", "н": "h", "о": "o", "р": "p",
    "с": "c", "т": "t", "у": "y", "х": "x", "і": "i", "ѕ": "s", "ԁ": "d", "ԛ": "q",
    "ԝ": "w", "һ": "h", "ӏ": "l", "ј": "j", "ɡ": "g", "α": "a", "β": "b", "ε": "e",
    "η": "n", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "τ": "t", "υ": "u",
    "χ": "x", "ω": "w",
}

_CONFUSABLE_CACHE: dict[str, str] = {}


def _latin_alias(ch: str) -> str:
    if ch in _CONFUSABLE_CACHE:
        return _CONFUSABLE_CACHE[ch]
    out = _FALLBACK_HOMOGLYPHS.get(ch, ch)
    try:
        info = confusables.is_confusable(ch, preferred_aliases=["latin"])
        if info:
            for item in info:
                if item.get("character") != ch:
                    continue
                for hg in item.get("homoglyphs", []):
                    c = hg.get("c", "")
                    if c and c.isascii() and c.isalpha():
                        out = c.lower()
                        break
                if out != ch:
                    break
    except Exception:
        pass
    _CONFUSABLE_CACHE[ch] = out
    return out


def decode_idna(text: str) -> str:
    """将 xn-- 标签解码为 Unicode；非法时原样返回。"""
    if "xn--" not in text.lower():
        return text
    labels = text.split(".")
    decoded: list[str] = []
    for label in labels:
        if label.lower().startswith("xn--"):
            try:
                decoded.append(label.encode("ascii").decode("idna"))
                continue
            except Exception:
                pass
        decoded.append(label)
    return ".".join(decoded)


def fold_confusables(text: str) -> str:
    out = []
    for ch in text:
        if ord(ch) < 128:
            out.append(ch)
        else:
            out.append(_latin_alias(ch))
    return "".join(out)


def norm_sld(value: str) -> str:
    """形近比对归一化：NFKC → TR39 同形字折叠 → 0/o、1/l、I/l、rn/m → 小写。"""
    if not value:
        return ""
    s = unicodedata.normalize("NFKC", value)
    s = decode_idna(s)
    s = fold_confusables(s)
    s = s.lower()
    s = s.replace("rn", "m")
    s = s.replace("0", "o").replace("1", "l").replace("i", "l")
    return s


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost))
        prev = cur
    return prev[-1]


@dataclass(frozen=True)
class HostInfo:
    raw: str
    subdomain: str = ""
    sld: str = ""
    suffix: str = ""
    registered: str = ""  # eTLD+1，小写 ASCII / punycode
    is_ip: bool = False
    is_valid: bool = False


_IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def is_ip_host(host: str) -> bool:
    h = host.strip("[]")
    if _IP_RE.match(h):
        try:
            ipaddress.ip_address(h)
            return True
        except ValueError:
            return False
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


def parse_host(host: str) -> HostInfo:
    raw = (host or "").strip().lower().rstrip(".")
    if not raw:
        return HostInfo(raw="")
    if is_ip_host(raw):
        return HostInfo(raw=raw, is_ip=True, is_valid=True)
    try:
        ascii_host = raw.encode("idna").decode("ascii")
    except Exception:
        ascii_host = raw
    ext = _EXTRACT(ascii_host)
    if not ext.suffix or not ext.domain:
        return HostInfo(raw=raw, is_valid=False, registered="")
    registered = f"{ext.domain}.{ext.suffix}"
    return HostInfo(
        raw=raw,
        subdomain=ext.subdomain,
        sld=ext.domain,
        suffix=ext.suffix,
        registered=registered,
        is_valid=bool(ext.domain and ext.suffix),
    )


def host_from_url(url: str) -> HostInfo | None:
    try:
        parts = urlsplit(url.strip())
    except Exception:
        return None
    if parts.scheme.lower() not in ("http", "https"):
        return None
    host = parts.hostname or ""
    if not host:
        return None
    return parse_host(host)


def domain_in_text(text: str) -> str | None:
    """从锚文本/可见文本中提取第一个域名实体（返回小写域名）。"""
    if not text:
        return None
    m = re.search(r"(?:https?://)?((?:[a-z0-9\u0080-\uffff](?:[a-z0-9\u0080-\uffff-]{0,61}[a-z0-9])?\.)+[a-z\u0080-\uffff]{2,63})", text, re.IGNORECASE)
    if not m:
        return None
    candidate = m.group(1).lower().strip(".")
    info = parse_host(candidate)
    if info.is_ip:
        return None
    return info.registered or candidate


def protected_set(rules_pkg: dict) -> list[str]:
    return [d.lower().strip() for d in rules_pkg.get("blacklists", {}).get("protected_domains", []) if d]


def is_protected(registered: str, rules_pkg: dict) -> bool:
    if not registered:
        return False
    return registered.lower() in set(protected_set(rules_pkg))
