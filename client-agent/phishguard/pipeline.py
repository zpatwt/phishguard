"""单封邮件扫描流水线：解析 → 评分 → 脱敏告警组装 → Egress Guard。"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from . import egress
from .domains import parse_host
from .parser import ParsedMail, ParseError, parse_mail
from .rules_engine import VerdictResult, evaluate, load_rules

TZ8 = timezone(timedelta(hours=8))
DEFAULT_CLIENT_ID = "pg-dev-7a3b9c12"


@dataclass
class ScanOutcome:
    local_mail_hash: str
    local_case_id: str
    state: str  # SCANNED / QUEUED / BLOCKED / FAILED
    fail_stage: str | None = None
    blocked_stage: str | None = None
    reason: str | None = None
    parsed: ParsedMail | None = None
    verdict: VerdictResult | None = None
    alert: dict | None = None
    egress: egress.EgressResult | None = None
    skipped_oversize: int = 0
    counted: bool = False


def now_iso() -> str:
    return datetime.now(TZ8).isoformat(timespec="seconds")


def make_local_case_id(local_mail_hash: str, when: datetime | None = None, seq: int | None = None,
                       code: str | None = None) -> str:
    dt = when or datetime.now(TZ8)
    day = dt.strftime("%Y%m%d")
    c = (code or local_mail_hash[:4]).upper()
    c = "".join(ch if ch.isalnum() else "0" for ch in c)[:4].ljust(4, "0")
    s = seq if seq is not None else (int(local_mail_hash[4:8], 16) % 9000) + 1000
    return f"PG-{c}-{day}-{s % 10000:04d}"


def _valid_domain(dom: str | None) -> str | None:
    if not dom:
        return None
    info = parse_host(dom)
    return info.registered if info.is_valid and info.registered and not info.is_ip else None


def build_alert(
    parsed: ParsedMail,
    verdict: VerdictResult,
    rules_pkg: dict,
    *,
    client_id: str = DEFAULT_CLIENT_ID,
    local_case_id: str,
    local_mail_hash: str,
    ingest_source: str = "eml_import",
    scanned_at: str | None = None,
) -> dict:
    sender_domain = _valid_domain(parsed.from_registered)
    if not sender_domain:
        sender_domain = "unknown.invalid"
    reply_domain = _valid_domain(parsed.reply_registered)
    idem = "sha256:" + hashlib.sha256(f"{client_id}|{local_mail_hash}".encode()).hexdigest()
    auth = parsed.auth
    alert = {
        "schema_version": "1.0",
        "idempotency_key": idem,
        "client_id": client_id,
        "local_case_id": local_case_id,
        "rule_bundle_version": str(rules_pkg.get("version", "v1.0.0")),
        "ingest_source": ingest_source,
        "received_hour": parsed.received_hour,
        "scanned_at": scanned_at or now_iso(),
        "mail_meta": {
            "sender_domain": sender_domain,
            "reply_to_domain": reply_domain,
            "subject_length": min(parsed.subject_length, 2000),
            "subject_bait_tags": [t for t in verdict.subject_bait_tags if t][:10],
            "auth_header_status": {
                "spf": auth.top.get("spf", "none"),
                "dkim": auth.top.get("dkim", "none"),
                "dmarc": auth.top.get("dmarc", "none"),
                "header_conflict": bool(auth.header_conflict),
            },
            "received_hop_count": min(parsed.received_hops, 50),
        },
        "indicators": {
            "link_count": min(verdict.link_count, 10000),
            "suspicious_url_domains": [d for d in verdict.suspicious_url_domains if _valid_domain(d)][:50],
            "attachments": verdict.attachments[:20],
        },
        "verdict": {
            "sum_weights": verdict.sum_weights,
            "override_floor": verdict.override_floor,
            "risk_score": verdict.risk_score,
            "risk_level": verdict.risk_level if verdict.risk_level in ("MEDIUM", "HIGH") else "MEDIUM",
            "evidences": verdict.evidences,
        },
    }
    return alert


def scan_bytes(
    raw: bytes,
    rules_pkg: dict | None = None,
    *,
    client_id: str = DEFAULT_CLIENT_ID,
    ingest_source: str = "eml_import",
    local_case_id: str | None = None,
    scanned_at: str | None = None,
    when: datetime | None = None,
) -> ScanOutcome:
    rules_pkg = rules_pkg or load_rules()
    local_hash = hashlib.sha256(raw).hexdigest()
    case_id = local_case_id or make_local_case_id(local_hash, when=when)
    try:
        parsed = parse_mail(raw)
    except ParseError as exc:
        return ScanOutcome(
            local_mail_hash=local_hash,
            local_case_id=case_id,
            state="FAILED",
            fail_stage="PARSE",
            reason=exc.code,
        )
    verdict = evaluate(parsed, rules_pkg)
    if verdict.risk_level == "LOW":
        return ScanOutcome(
            local_mail_hash=local_hash,
            local_case_id=case_id,
            state="SCANNED",
            parsed=parsed,
            verdict=verdict,
            skipped_oversize=parsed.skipped_oversize_count,
            counted=True,
        )
    alert = build_alert(
        parsed, verdict, rules_pkg,
        client_id=client_id,
        local_case_id=case_id,
        local_mail_hash=local_hash,
        ingest_source=ingest_source,
        scanned_at=scanned_at,
    )
    eg = egress.guard(alert, rules_pkg)
    if not eg.allowed:
        return ScanOutcome(
            local_mail_hash=local_hash,
            local_case_id=case_id,
            state="BLOCKED",
            blocked_stage=eg.stage,
            reason="; ".join(eg.reasons)[:500],
            parsed=parsed,
            verdict=verdict,
            alert=alert,
            egress=eg,
            skipped_oversize=parsed.skipped_oversize_count,
        )
    return ScanOutcome(
        local_mail_hash=local_hash,
        local_case_id=case_id,
        state="QUEUED",
        parsed=parsed,
        verdict=verdict,
        alert=alert,
        egress=eg,
        skipped_oversize=parsed.skipped_oversize_count,
    )


def scan_eml_file(path: str, rules_pkg: dict | None = None, **kwargs) -> ScanOutcome:
    from pathlib import Path
    raw = Path(path).read_bytes()
    return scan_bytes(raw, rules_pkg, **kwargs)
