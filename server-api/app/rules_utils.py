"""规则包摘要、版本递增、Schema 校验与默认规则装载。"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

from .config import DEFAULT_RULES_PATH, RULE_VERSION_DEFAULT, SCHEMAS_DIR
from .db import now_iso

_VERSION_RE = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")


def canonical_rules_sha256(rules: list, blacklists: dict) -> str:
    body = {"rules": rules, "blacklists": blacklists}
    canonical = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def bump_patch(version: str) -> str:
    m = _VERSION_RE.match(version or "")
    if not m:
        return "v1.0.1"
    major, minor, patch = (int(x) for x in m.groups())
    return f"v{major}.{minor}.{patch + 1}"


def build_package(version: str, rules: list, blacklists: dict, updated_at: str | None = None,
                  change_note: str | None = None) -> dict:
    pkg = {
        "version": version,
        "rules": rules,
        "blacklists": blacklists,
        "updated_at": updated_at or now_iso(),
        "sha256": canonical_rules_sha256(rules, blacklists),
    }
    if change_note is not None:
        pkg["change_note"] = change_note
    return pkg


def _rules_schema() -> dict:
    return json.loads((SCHEMAS_DIR / "rules_package.schema.json").read_text(encoding="utf-8"))


def validate_package(pkg: dict) -> list[str]:
    v = Draft202012Validator(_rules_schema(), format_checker=FormatChecker())
    errs = sorted(v.iter_errors(pkg), key=lambda e: list(e.path))
    return [f"{'/'.join(str(x) for x in e.path)}: {e.message}" for e in errs[:10]]


def load_default_rules() -> dict:
    data = json.loads(Path(DEFAULT_RULES_PATH).read_text(encoding="utf-8"))
    return data


def seed_default_rules(conn, actor: str = "system", actor_role: str = "system") -> dict:
    """若没有任何规则版本，则写入 shared/rules.json 作为 v1.0.0 当前版本。"""
    from .audit import append_audit

    row = conn.execute("SELECT 1 FROM rule_versions LIMIT 1").fetchone()
    if row:
        return get_current_package(conn)
    data = load_default_rules()
    version = data.get("version") or RULE_VERSION_DEFAULT
    updated_at = data.get("updated_at") or now_iso()
    change_note = data.get("change_note")
    pkg = build_package(version, data["rules"], data["blacklists"], updated_at=updated_at, change_note=change_note)
    conn.execute(
        "INSERT INTO rule_versions (version, sha256, payload_json, change_note, created_by, created_at, is_current)"
        " VALUES (?, ?, ?, ?, ?, ?, 1)",
        (version, pkg["sha256"], json.dumps(pkg, ensure_ascii=False), change_note, actor, updated_at),
    )
    append_audit(conn, actor=actor, actor_role=actor_role, action="rule.publish", target=version,
                 detail="初始化默认规则包")
    return pkg


def get_current_row(conn):
    return conn.execute("SELECT * FROM rule_versions WHERE is_current = 1 ORDER BY id DESC LIMIT 1").fetchone()


def get_current_package(conn) -> dict:
    row = get_current_row(conn)
    if not row:
        raise RuntimeError("没有当前规则版本")
    pkg = json.loads(row["payload_json"])
    pkg["sha256"] = row["sha256"]
    return pkg
