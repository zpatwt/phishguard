"""PhishGuard 平台 FastAPI 应用（9 组接口 / 17 路径 / 20 操作）。"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Annotated, Any, Literal

from fastapi import Body, Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi import Path as ApiPath
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from jsonschema import Draft202012Validator, FormatChecker
from pydantic import BaseModel, ConfigDict, Field

from . import audit as audit_mod
from .config import (
    DEFAULT_DB_PATH,
    EVALUATION_REPORT_PATH,
    JWT_SECRET,
    LOGIN_LOCK_SECONDS,
    LOGIN_MAX_FAILURES,
    LOGIN_WINDOW_SECONDS,
    SCHEMAS_DIR,
    SHARED_DIR,
)
from .db import connect, immediate, init_db, now_iso, today_str
from .rules_utils import (
    build_package,
    bump_patch,
    canonical_rules_sha256,
    get_current_package,
    get_current_row,
    validate_package,
)
from .security import (
    CLIENT_ID_RE,
    create_jwt,
    decode_jwt,
    generate_client_id,
    hash_password,
    new_pair_token,
    sha256_hex,
    verify_password,
)

DIM_NAMES = {
    "identity_auth": "身份与认证",
    "lookalike_domain": "形近仿冒域名",
    "phishing_url": "链接与 HTML 欺骗",
    "attachment_magic": "附件魔数家族",
    "blacklist_bait": "黑名单与诱饵内容",
}
DIM_ORDER = list(DIM_NAMES.keys())
TZ8 = timezone(timedelta(hours=8))


def _load_schema(name: str) -> dict:
    return json.loads((SCHEMAS_DIR / name).read_text(encoding="utf-8"))


ALERT_SCHEMA = _load_schema("alert.schema.json")
STATS_SCHEMA = _load_schema("stats_daily.schema.json")


def _now() -> str:
    return now_iso()


def _parse_dt(s: str) -> datetime | None:
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=TZ8)
        return dt
    except Exception:
        return None


def _schema_errors(schema: dict, payload: Any) -> list[str]:
    if not isinstance(payload, dict):
        return ["请求体必须为 JSON 对象"]
    v = Draft202012Validator(schema, format_checker=FormatChecker())
    errs = sorted(v.iter_errors(payload), key=lambda e: [str(x) for x in e.path])
    return [f"{'/'.join(str(x) for x in e.path)}: {e.message}" for e in errs[:5]]


# ---------------------------------------------------------------------------
# Pydantic 请求模型
# ---------------------------------------------------------------------------
class LoginRequest(BaseModel):
    username: str
    password: str


class TokenCreateRequest(BaseModel):
    label: str | None = None
    user_id: int | None = None
    client_id: str | None = None


class VerdictRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: Literal["appeal", "confirm_malicious", "false_positive", "blocklist"]
    reason: str | None = Field(default=None, max_length=500)
    blacklist_type: Literal["sender_domain", "attachment_sha256"] | None = None
    blacklist_value: str | None = Field(default=None, max_length=253)


class RuleRollbackRequest(BaseModel):
    target_version: str
    change_note: str | None = None


class AuditVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    seq_id: int | None = Field(default=None, ge=1, le=2**62)
    entry_hash: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")


# ---------------------------------------------------------------------------
# 应用工厂
# ---------------------------------------------------------------------------
def create_app(
    db_path: str | Path | None = None,
    jwt_secret: str | None = None,
    *,
    login_max_failures: int | None = None,
    login_window_seconds: int | None = None,
    login_lock_seconds: int | None = None,
    auto_init: bool = True,
) -> FastAPI:
    app = FastAPI(title="PhishGuard API", version="1.0.0", docs_url="/docs", redoc_url=None)
    app.state.db_path = str(db_path or DEFAULT_DB_PATH)
    app.state.jwt_secret = jwt_secret or JWT_SECRET
    app.state.login_max_failures = login_max_failures if login_max_failures is not None else LOGIN_MAX_FAILURES
    app.state.login_window_seconds = login_window_seconds if login_window_seconds is not None else LOGIN_WINDOW_SECONDS
    app.state.login_lock_seconds = login_lock_seconds if login_lock_seconds is not None else LOGIN_LOCK_SECONDS

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:5173", "http://127.0.0.1:5173", "http://127.0.0.1:8000"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    if auto_init:
        init_db(app.state.db_path)

    @app.exception_handler(RequestValidationError)
    async def _validation_handler(request: Request, exc: RequestValidationError):
        msgs = []
        for e in exc.errors()[:5]:
            loc = ".".join(str(x) for x in e.get("loc", []))
            msgs.append(f"{loc}: {e.get('msg', 'invalid')}")
        return JSONResponse(status_code=422, content={"detail": "参数校验失败: " + "; ".join(msgs)})

    # ------------------------------------------------------------------ deps
    def get_db(request: Request):
        conn = connect(request.app.state.db_path)
        try:
            yield conn
        finally:
            conn.close()

    def get_current_user(
        request: Request,
        authorization: str | None = Header(default=None),
        conn: sqlite3.Connection = Depends(get_db),
    ) -> dict:
        if not authorization or not authorization.lower().startswith("bearer "):
            raise HTTPException(401, "未认证：缺少 Bearer JWT")
        token = authorization.split(" ", 1)[1].strip()
        payload = decode_jwt(token, request.app.state.jwt_secret)
        if not payload or "uid" not in payload:
            raise HTTPException(401, "未认证：JWT 无效或已过期")
        row = conn.execute(
            "SELECT id, username, display_name, role, is_active FROM users WHERE id=?", (payload["uid"],)).fetchone()
        if not row:
            raise HTTPException(401, "未认证：用户不存在")
        if not int(row["is_active"]):
            raise HTTPException(403, "账号已停用")
        return dict(row)

    def require_role(*roles: str):
        def _dep(user: dict = Depends(get_current_user)) -> dict:
            if user["role"] not in roles:
                raise HTTPException(403, "权限不足")
            return user
        return _dep

    def get_current_agent(
        request: Request,
        x_agent_token: str | None = Header(default=None, alias="X-Agent-Token"),
        authorization: str | None = Header(default=None),
        conn: sqlite3.Connection = Depends(get_db),
    ) -> dict:
        token = x_agent_token
        if not token and authorization and authorization.lower().startswith("bearer "):
            token = authorization.split(" ", 1)[1].strip()
        if not token:
            raise HTTPException(401, "未认证：缺少 Agent Token")
        row = conn.execute(
            "SELECT t.*, u.is_active AS user_active FROM agent_tokens t JOIN users u ON u.id=t.user_id"
            " WHERE t.token_sha256=?", (sha256_hex(token),)
        ).fetchone()
        if not row or int(row["revoked"]):
            raise HTTPException(401, "Agent Token 无效或已吊销")
        if not int(row["user_active"]):
            raise HTTPException(401, "Agent Token 所属账号已停用")
        return dict(row)

    # ------------------------------------------------------------------ helpers
    def _alert_record(conn: sqlite3.Connection, row: sqlite3.Row) -> dict:
        payload = json.loads(row["payload_json"])
        payload.update({
            "id": int(row["id"]),
            "user_id": int(row["user_id"]),
            "verdict_status": row["verdict_status"],
            "verdict_reason": row["verdict_reason"],
            "verdict_at": row["verdict_at"],
            "verdict_by": row["verdict_by"],
            "created_at": row["created_at"],
        })
        tags = conn.execute(
            "SELECT blacklist_type, blacklist_value, rule_version, tagged_at FROM alert_retro_tags"
            " WHERE alert_id=? ORDER BY id", (int(row["id"]),)
        ).fetchall()
        payload["retro_tags"] = [dict(t) for t in tags]
        return payload

    def _assign_campaign(conn: sqlite3.Connection, alert_id: int, user_id: int, payload: dict, now: str) -> None:
        meta = payload["mail_meta"]
        ind = payload["indicators"]
        att_shas = [a["sha256"] for a in ind.get("attachments", []) if a.get("sha256")]
        att_sha = att_shas[0] if att_shas else ""
        bait = ",".join(sorted(meta.get("subject_bait_tags") or []))
        sig = hashlib.sha256(f"{meta['sender_domain']}|{att_sha}|{bait}".encode("utf-8")).hexdigest()
        row = conn.execute("SELECT id FROM campaigns WHERE signature=?", (sig,)).fetchone()
        if row:
            cid = int(row["id"])
            conn.execute(
                "UPDATE campaigns SET alert_count = alert_count + 1, last_seen=?, window_end=?, updated_at=? WHERE id=?",
                (now, now, now, cid),
            )
        else:
            title = f"{meta['sender_domain']} 同源钓鱼活动"
            cur = conn.execute(
                "INSERT INTO campaigns (signature, sender_domain, title, attachment_sha256, bait_tags_json,"
                " window_start, window_end, alert_count, affected_users, first_seen, last_seen, created_at, updated_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0, ?, ?, ?, ?)",
                (sig, meta["sender_domain"], title, att_sha or None, json.dumps(meta.get("subject_bait_tags") or [], ensure_ascii=False),
                 now, now, now, now, now, now),
            )
            cid = int(cur.lastrowid)
        conn.execute("INSERT OR IGNORE INTO campaign_alerts (campaign_id, alert_id) VALUES (?, ?)", (cid, alert_id))
        affected = conn.execute(
            "SELECT COUNT(DISTINCT a.user_id) FROM campaign_alerts ca JOIN alerts a ON a.id = ca.alert_id WHERE ca.campaign_id=?",
            (cid,),
        ).fetchone()[0]
        conn.execute(
            "UPDATE campaigns SET alert_count = (SELECT COUNT(*) FROM campaign_alerts WHERE campaign_id=?),"
            " affected_users=?, last_seen=?, window_end=?, updated_at=? WHERE id=?",
            (cid, int(affected), now, now, now, cid),
        )

    def _stats_overview(conn: sqlite3.Connection, scope_user: int | None) -> dict:
        where_u = " WHERE user_id = ?" if scope_user is not None else ""
        params = (scope_user,) if scope_user is not None else ()

        scanned_total = int(conn.execute(
            f"SELECT COALESCE(SUM(scanned_total), 0) AS n FROM daily_scan_stats{where_u}", params).fetchone()["n"])
        alerts_total = int(conn.execute(f"SELECT COUNT(*) AS n FROM alerts{where_u}", params).fetchone()["n"])
        high = int(conn.execute(
            f"SELECT COUNT(*) AS n FROM alerts WHERE risk_level='HIGH'" + (" AND user_id=?" if scope_user is not None else ""),
            params).fetchone()["n"])
        confirmed = int(conn.execute(
            f"SELECT COUNT(*) AS n FROM alerts WHERE verdict_status='confirmed_malicious'" + (" AND user_id=?" if scope_user is not None else ""),
            params).fetchone()["n"])
        fp = int(conn.execute(
            f"SELECT COUNT(*) AS n FROM alerts WHERE verdict_status='false_positive'" + (" AND user_id=?" if scope_user is not None else ""),
            params).fetchone()["n"])
        disposed = confirmed + fp
        high_risk_ratio = round(high / alerts_total, 4) if alerts_total else 0.0
        cm_rate = round(confirmed / disposed, 4) if disposed else 0.0
        fp_rate = round(fp / disposed, 4) if disposed else 0.0

        today = datetime.now(TZ8).date()
        trend = []
        for i in range(6, -1, -1):
            d = (today - timedelta(days=i)).strftime("%Y-%m-%d")
            if scope_user is not None:
                sc = conn.execute("SELECT COALESCE(SUM(scanned_total),0) AS n FROM daily_scan_stats WHERE date=? AND user_id=?", (d, scope_user)).fetchone()["n"]
                al = conn.execute("SELECT COUNT(*) AS n FROM alerts WHERE substr(created_at,1,10)=? AND user_id=?", (d, scope_user)).fetchone()["n"]
            else:
                sc = conn.execute("SELECT COALESCE(SUM(scanned_total),0) AS n FROM daily_scan_stats WHERE date=?", (d,)).fetchone()["n"]
                al = conn.execute("SELECT COUNT(*) AS n FROM alerts WHERE substr(created_at,1,10)=?", (d,)).fetchone()["n"]
            trend.append({"date": d, "scanned": int(sc), "alerts": int(al)})

        dist = []
        for key in DIM_ORDER:
            if scope_user is not None:
                cnt = conn.execute(
                    "SELECT COUNT(DISTINCT ae.alert_id) AS n FROM alert_evidences ae JOIN alerts a ON a.id=ae.alert_id"
                    " WHERE ae.dimension=? AND a.user_id=?", (key, scope_user)).fetchone()["n"]
            else:
                cnt = conn.execute(
                    "SELECT COUNT(DISTINCT ae.alert_id) AS n FROM alert_evidences ae WHERE ae.dimension=?", (key,)).fetchone()["n"]
            dist.append({"dimension": DIM_NAMES[key], "count": int(cnt)})

        return {
            "scope": "self" if scope_user is not None else "org",
            "scanned_total": scanned_total,
            "alerts_total": alerts_total,
            "high_risk_ratio": high_risk_ratio,
            "high_alerts_total": high,
            "disposed_total": disposed,
            "confirmed_malicious_rate": cm_rate,
            "false_positive_rate": fp_rate,
            "trend_7d": trend,
            "attack_dimension_distribution": dist,
            "generated_at": _now(),
        }

    def _campaigns_payload(conn: sqlite3.Connection, scope_user: int | None) -> list[dict]:
        if scope_user is None:
            rows = conn.execute("SELECT * FROM campaigns ORDER BY last_seen DESC, id DESC").fetchall()
            out = []
            for r in rows:
                out.append({
                    "id": int(r["id"]), "signature": r["signature"], "sender_domain": r["sender_domain"],
                    "title": r["title"], "attachment_sha256": r["attachment_sha256"],
                    "bait_tags": json.loads(r["bait_tags_json"] or "[]"),
                    "window_start": r["window_start"], "window_end": r["window_end"],
                    "alert_count": int(r["alert_count"]), "affected_users": int(r["affected_users"]),
                    "first_seen": r["first_seen"], "last_seen": r["last_seen"],
                })
            return out
        rows = conn.execute(
            "SELECT c.*, COUNT(DISTINCT a.id) AS my_alerts, MAX(a.created_at) AS my_last"
            " FROM campaigns c JOIN campaign_alerts ca ON ca.campaign_id=c.id JOIN alerts a ON a.id=ca.alert_id"
            " WHERE a.user_id=? GROUP BY c.id ORDER BY c.last_seen DESC, c.id DESC", (scope_user,)
        ).fetchall()
        out = []
        for r in rows:
            out.append({
                "id": int(r["id"]), "signature": r["signature"], "sender_domain": r["sender_domain"],
                "title": r["title"], "attachment_sha256": r["attachment_sha256"],
                "bait_tags": json.loads(r["bait_tags_json"] or "[]"),
                "window_start": r["window_start"], "window_end": r["window_end"],
                "alert_count": int(r["my_alerts"] or 0), "affected_users": 1,
                "first_seen": r["first_seen"], "last_seen": r["last_seen"],
            })
        return out

    def _efficacy(conn: sqlite3.Connection, pkg: dict) -> list[dict]:
        result = []
        for rule in pkg.get("rules", []):
            rid = rule["id"]
            hits = int(conn.execute(
                "SELECT COUNT(DISTINCT alert_id) AS n FROM alert_evidences WHERE rule_id=?", (rid,)).fetchone()["n"])
            cm = int(conn.execute(
                "SELECT COUNT(DISTINCT ae.alert_id) AS n FROM alert_evidences ae JOIN alerts a ON a.id=ae.alert_id"
                " WHERE ae.rule_id=? AND a.verdict_status='confirmed_malicious'", (rid,)).fetchone()["n"])
            fp = int(conn.execute(
                "SELECT COUNT(DISTINCT ae.alert_id) AS n FROM alert_evidences ae JOIN alerts a ON a.id=ae.alert_id"
                " WHERE ae.rule_id=? AND a.verdict_status='false_positive'", (rid,)).fetchone()["n"])
            denom = cm + fp
            result.append({
                "rule_id": rid, "hits": hits, "confirmed_malicious": cm, "false_positive": fp,
                "confirmed_malicious_rate": round(cm / denom, 4) if denom else 0.0,
                "false_positive_rate": round(fp / denom, 4) if denom else 0.0,
            })
        return result

    # ================================================================== 1. auth
    @app.post("/api/v1/auth/login")
    def login(body: LoginRequest, request: Request, conn: sqlite3.Connection = Depends(get_db)):
        now = datetime.now(TZ8)
        user_row = conn.execute("SELECT * FROM users WHERE username=?", (body.username,)).fetchone()
        client_ip = request.client.host if request.client else "unknown"
        buckets = [f"ip:{client_ip}", f"user:{body.username}"]

        def bucket_locked(key: str) -> bool:
            r = conn.execute("SELECT * FROM login_throttle WHERE bucket_key=?", (key,)).fetchone()
            if not r or not r["locked_until"]:
                return False
            dt = _parse_dt(r["locked_until"])
            return bool(dt and dt > now)

        if any(bucket_locked(k) for k in buckets):
            raise HTTPException(429, "登录失败次数过多，请稍后再试")

        ok = bool(user_row and verify_password(body.password, user_row["password_hash"]))
        if not ok:
            with immediate(conn):
                for key in buckets:
                    r = conn.execute("SELECT * FROM login_throttle WHERE bucket_key=?", (key,)).fetchone()
                    ws = _parse_dt(r["window_start"]) if r else None
                    if not r or ws is None or (now - ws).total_seconds() > app.state.login_window_seconds:
                        failures, window_start = 1, now
                    else:
                        failures, window_start = int(r["failures"]) + 1, ws
                    locked_until = None
                    if failures >= app.state.login_max_failures:
                        locked_until = (now + timedelta(seconds=app.state.login_lock_seconds)).isoformat(timespec="seconds")
                    conn.execute(
                        "INSERT INTO login_throttle (bucket_key, window_start, failures, locked_until) VALUES (?, ?, ?, ?)"
                        " ON CONFLICT(bucket_key) DO UPDATE SET window_start=excluded.window_start,"
                        " failures=excluded.failures, locked_until=excluded.locked_until",
                        (key, window_start.isoformat(timespec="seconds"), failures, locked_until),
                    )
                role = user_row["role"] if user_row else "system"
                audit_mod.append_audit(conn, actor=body.username, actor_role=role, action="auth.login.failed",
                                       target="login", detail="凭据错误")
            if any(bucket_locked(k) for k in buckets):
                raise HTTPException(429, "登录失败次数过多，请稍后再试")
            raise HTTPException(401, "用户名或密码错误")

        if not int(user_row["is_active"]):
            with immediate(conn):
                audit_mod.append_audit(conn, actor=user_row["username"], actor_role=user_row["role"],
                                       action="auth.login.failed", target="login", detail="账号已停用")
            raise HTTPException(403, "账号已停用")

        with immediate(conn):
            for key in buckets:
                conn.execute("DELETE FROM login_throttle WHERE bucket_key=?", (key,))
            audit_mod.append_audit(conn, actor=user_row["username"], actor_role=user_row["role"],
                                   action="auth.login.success", target="login", detail="")
        token = create_jwt(dict(user_row), app.state.jwt_secret, now=now)
        return {
            "access_token": token, "token_type": "bearer", "expires_in": 7200,
            "user": {"id": int(user_row["id"]), "username": user_row["username"],
                     "display_name": user_row["display_name"], "role": user_row["role"]},
        }

    # ================================================================== 2. tokens
    @app.get("/api/v1/tokens")
    def list_tokens(
        user_id: int | None = Query(default=None),
        include_revoked: bool = Query(default=False),
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0, le=1_000_000),
        user: dict = Depends(require_role("employee", "admin")),
        conn: sqlite3.Connection = Depends(get_db),
    ):
        where, params = [], []
        if user["role"] == "employee":
            where.append("user_id = ?")
            params.append(user["id"])
        elif user_id is not None:
            where.append("user_id = ?")
            params.append(user_id)
        if not include_revoked:
            where.append("revoked = 0")
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        total = int(conn.execute(f"SELECT COUNT(*) AS n FROM agent_tokens{clause}", params).fetchone()["n"])
        rows = conn.execute(
            f"SELECT id, client_id, label, user_id, revoked, created_at FROM agent_tokens{clause}"
            " ORDER BY id DESC LIMIT ? OFFSET ?", params + [limit, offset]
        ).fetchall()
        return {
            "items": [{"id": int(r["id"]), "client_id": r["client_id"], "label": r["label"],
                       "user_id": int(r["user_id"]), "revoked": bool(r["revoked"]), "created_at": r["created_at"]} for r in rows],
            "total": total, "limit": limit, "offset": offset,
        }

    @app.get("/api/v1/users")
    def list_users(
        role: str | None = Query(default=None, pattern="^(employee|admin|auditor)$"),
        user: dict = Depends(require_role("admin")),
        conn: sqlite3.Connection = Depends(get_db),
    ):
        """仅 admin：列出用户（供设备绑定选择归属员工），绝不返回口令哈希。"""
        where, params = [], []
        if role:
            where.append("role = ?")
            params.append(role)
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        rows = conn.execute(
            f"SELECT id, username, display_name, role, is_active FROM users{clause} ORDER BY id", params
        ).fetchall()
        items = [{"id": int(r["id"]), "username": r["username"], "display_name": r["display_name"],
                  "role": r["role"], "is_active": bool(r["is_active"])} for r in rows]
        return {"items": items, "total": len(items)}

    @app.post("/api/v1/tokens", status_code=201)
    def create_token(
        body: TokenCreateRequest,
        user: dict = Depends(require_role("employee", "admin")),
        conn: sqlite3.Connection = Depends(get_db),
    ):
        target_user_id = body.user_id if body.user_id is not None else int(user["id"])
        if user["role"] == "employee" and target_user_id != int(user["id"]):
            raise HTTPException(403, "员工只能为本人签发 Token")
        target = conn.execute(
            "SELECT id, username, display_name, role, is_active FROM users WHERE id=?", (target_user_id,)).fetchone()
        if not target:
            raise HTTPException(404, "目标用户不存在")
        if body.label is not None and len(body.label) > 60:
            raise HTTPException(422, "设备备注名过长")
        manual = body.client_id is not None
        if manual and not CLIENT_ID_RE.match(body.client_id or ""):
            raise HTTPException(422, "client_id 格式非法")
        now = _now()
        try:
            with immediate(conn):
                if manual:
                    if conn.execute("SELECT 1 FROM agent_tokens WHERE client_id=?", (body.client_id,)).fetchone():
                        raise HTTPException(409, "client_id 已存在")
                    cid = body.client_id
                else:
                    cid = generate_client_id(conn)
                token_plain = new_pair_token()
                cur = conn.execute(
                    "INSERT INTO agent_tokens (user_id, client_id, label, token_sha256, revoked, created_at)"
                    " VALUES (?, ?, ?, ?, 0, ?)",
                    (target_user_id, cid, body.label, sha256_hex(token_plain), now),
                )
                audit_mod.append_audit(conn, actor=user["username"], actor_role=user["role"], action="token.create",
                                       target=cid, detail=f"user_id={target_user_id}")
                token_id = int(cur.lastrowid)
        except sqlite3.IntegrityError:
            raise HTTPException(409, "client_id 或 Token 唯一约束冲突")
        return {
            "id": token_id, "client_id": cid, "label": body.label, "user_id": target_user_id,
            "token": token_plain, "created_at": now,
        }

    @app.delete("/api/v1/tokens/{token_id}")
    def revoke_token(
        token_id: Annotated[int, ApiPath(ge=1, le=2**62)],
        user: dict = Depends(require_role("employee", "admin")),
        conn: sqlite3.Connection = Depends(get_db),
    ):
        row = conn.execute("SELECT * FROM agent_tokens WHERE id=?", (token_id,)).fetchone()
        if not row:
            raise HTTPException(404, "Token 不存在")
        if user["role"] == "employee" and int(row["user_id"]) != int(user["id"]):
            raise HTTPException(404, "Token 不存在")
        now = _now()
        with immediate(conn):
            conn.execute("UPDATE agent_tokens SET revoked=1, revoked_at=COALESCE(revoked_at, ?) WHERE id=?", (now, token_id))
            audit_mod.append_audit(conn, actor=user["username"], actor_role=user["role"], action="token.revoke",
                                   target=row["client_id"], detail="单端吊销")
        return {"id": token_id, "revoked": True}

    # ================================================================== 3. alerts 上报
    @app.post("/api/v1/alerts")
    def submit_alert(
        payload: Any = Body(...),
        agent: dict = Depends(get_current_agent),
        conn: sqlite3.Connection = Depends(get_db),
    ):
        if not isinstance(payload, dict):
            raise HTTPException(422, "请求体必须为 JSON 对象")
        if payload.get("client_id") != agent["client_id"]:
            raise HTTPException(403, "client_id 与 Agent Token 绑定不一致")
        errs = _schema_errors(ALERT_SCHEMA, payload)
        if errs:
            raise HTTPException(422, "告警 Schema 校验失败: " + "; ".join(errs))
        now = _now()
        idem = payload["idempotency_key"]
        cid = agent["client_id"]
        try:
            with immediate(conn):
                existing = conn.execute(
                    "SELECT id FROM alerts WHERE client_id=? AND idempotency_key=?", (cid, idem)).fetchone()
                if existing:
                    deduplicated, alert_id = True, int(existing["id"])
                else:
                    meta = payload["mail_meta"]
                    ind = payload["indicators"]
                    verdict = payload["verdict"]
                    cur = conn.execute(
                        "INSERT INTO alerts (user_id, client_id, idempotency_key, local_case_id, schema_version,"
                        " rule_bundle_version, ingest_source, received_hour, scanned_at, sender_domain, reply_to_domain,"
                        " subject_length, risk_level, risk_score, sum_weights, override_floor, verdict_status,"
                        " payload_json, created_at, updated_at)"
                        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)",
                        (
                            int(agent["user_id"]), cid, idem, payload["local_case_id"], payload["schema_version"],
                            payload["rule_bundle_version"], payload["ingest_source"], payload["received_hour"],
                            payload["scanned_at"], meta["sender_domain"], meta.get("reply_to_domain"),
                            int(meta["subject_length"]), verdict["risk_level"], int(verdict["risk_score"]),
                            int(verdict["sum_weights"]), int(verdict["override_floor"]),
                            json.dumps(payload, ensure_ascii=False), now, now,
                        ),
                    )
                    alert_id = int(cur.lastrowid)
                    for ev in verdict["evidences"]:
                        conn.execute(
                            "INSERT OR IGNORE INTO alert_evidences (alert_id, rule_id, dimension, weight, override_floor, summary)"
                            " VALUES (?, ?, ?, ?, ?, ?)",
                            (alert_id, ev["rule_id"], ev["dimension"], int(ev["weight"]),
                             ev.get("override_floor"), ev["summary"]),
                        )
                    for att in ind.get("attachments", []):
                        conn.execute(
                            "INSERT OR IGNORE INTO alert_attachments (alert_id, ext_declared, magic_family, double_ext,"
                            " zip_suspicious_entry, size_bytes, sha256) VALUES (?, ?, ?, ?, ?, ?, ?)",
                            (alert_id, att["ext_declared"], att["magic_family"], 1 if att["double_ext"] else 0,
                             1 if att["zip_suspicious_entry"] else 0, int(att["size_bytes"]), att["sha256"]),
                        )
                    _assign_campaign(conn, alert_id, int(agent["user_id"]), payload, now)
                    deduplicated = False
        except sqlite3.IntegrityError:
            row = conn.execute(
                "SELECT id FROM alerts WHERE client_id=? AND idempotency_key=?", (cid, idem)).fetchone()
            if not row:
                raise
            deduplicated, alert_id = True, int(row["id"])
        resp = {"status": "REPORTED", "deduplicated": deduplicated, "id": alert_id,
                "client_id": cid, "idempotency_key": idem}
        if deduplicated:
            return JSONResponse(status_code=200, content=resp)
        return JSONResponse(status_code=201, content=resp)

    # ================================================================== 4. stats daily
    @app.post("/api/v1/stats/daily")
    def submit_daily_stats(
        payload: Any = Body(...),
        agent: dict = Depends(get_current_agent),
        conn: sqlite3.Connection = Depends(get_db),
    ):
        if not isinstance(payload, dict):
            raise HTTPException(422, "请求体必须为 JSON 对象")
        if payload.get("client_id") != agent["client_id"]:
            raise HTTPException(403, "client_id 与 Agent Token 绑定不一致")
        errs = _schema_errors(STATS_SCHEMA, payload)
        if errs:
            raise HTTPException(422, "每日计数 Schema 校验失败: " + "; ".join(errs))
        if payload["scanned_total"] != payload["low"] + payload["medium"] + payload["high"]:
            raise HTTPException(422, "scanned_total 必须等于 low + medium + high")
        try:
            stat_date = datetime.strptime(payload["date"], "%Y-%m-%d").date()
        except ValueError:
            raise HTTPException(422, "date 必须为合法的 YYYY-MM-DD 日期")
        if stat_date > datetime.now(TZ8).date() + timedelta(days=1):
            raise HTTPException(422, "date 不能是未来日期")
        now = _now()
        with immediate(conn):
            conn.execute(
                "INSERT INTO daily_scan_stats (client_id, user_id, date, scanned_total, low, medium, high, updated_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
                " ON CONFLICT(client_id, date) DO UPDATE SET user_id=excluded.user_id,"
                " scanned_total=excluded.scanned_total, low=excluded.low, medium=excluded.medium,"
                " high=excluded.high, updated_at=excluded.updated_at",
                (agent["client_id"], int(agent["user_id"]), payload["date"], payload["scanned_total"],
                 payload["low"], payload["medium"], payload["high"], now),
            )
        return {"status": "ok", "upserted": True, "client_id": agent["client_id"], "date": payload["date"]}

    # ================================================================== 5. rules/latest
    def _normalize_etag(value: str | None) -> str:
        if not value:
            return ""
        v = value.strip()
        if v.startswith("W/"):
            v = v[2:].strip()
        return v.strip('"')

    @app.get("/api/v1/rules/latest")
    def get_latest_rules(
        if_none_match: str | None = Header(default=None, alias="If-None-Match"),
        agent: dict = Depends(get_current_agent),
        conn: sqlite3.Connection = Depends(get_db),
    ):
        row = get_current_row(conn)
        if not row:
            raise HTTPException(500, "规则包未初始化")
        version = row["version"]
        etag = f'"{version}"'
        if _normalize_etag(if_none_match) == version:
            return Response(status_code=304, headers={"ETag": etag})
        pkg = get_current_package(conn)
        return JSONResponse(status_code=200, content=pkg, headers={"ETag": etag})

    # ================================================================== 6. alerts 检索与处置
    @app.get("/api/v1/alerts")
    def list_alerts(
        risk_level: Literal["MEDIUM", "HIGH"] | None = Query(default=None),
        status: Literal["pending", "appealed", "confirmed_malicious", "false_positive"] | None = Query(default=None),
        sender_domain: str | None = Query(default=None, max_length=253),
        start: str | None = Query(default=None, pattern=r"^\d{4}-\d{2}-\d{2}([T ].*)?$"),
        end: str | None = Query(default=None, pattern=r"^\d{4}-\d{2}-\d{2}([T ].*)?$"),
        include: Literal["retro_tagged"] | None = Query(default=None),
        retro_tagged: bool = Query(default=False),
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0, le=1_000_000),
        user: dict = Depends(get_current_user),
        conn: sqlite3.Connection = Depends(get_db),
    ):
        where, params = [], []
        if user["role"] == "employee":
            where.append("a.user_id = ?")
            params.append(user["id"])
        if risk_level:
            where.append("a.risk_level = ?")
            params.append(risk_level)
        if status:
            where.append("a.verdict_status = ?")
            params.append(status)
        if sender_domain:
            # 大小写不敏感的子串匹配：输入完整域名或部分关键字均可检索
            where.append("instr(lower(a.sender_domain), lower(?)) > 0")
            params.append(sender_domain.strip())
        if start:
            where.append("a.created_at >= ?")
            params.append(start)
        if end:
            # 裸日期（YYYY-MM-DD）按当天最后一秒处理，避免 "<= 2026-12-17" 漏掉当天全部告警
            where.append("a.created_at <= ?")
            params.append(end + "T23:59:59" if len(end) == 10 else end)
        if retro_tagged or include == "retro_tagged":
            where.append("EXISTS (SELECT 1 FROM alert_retro_tags t WHERE t.alert_id = a.id AND t.processed = 0)")
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        total = int(conn.execute(f"SELECT COUNT(*) AS n FROM alerts a{clause}", params).fetchone()["n"])
        rows = conn.execute(
            f"SELECT a.* FROM alerts a{clause} ORDER BY a.id DESC LIMIT ? OFFSET ?", params + [limit, offset]
        ).fetchall()
        return {"items": [_alert_record(conn, r) for r in rows], "total": total, "limit": limit, "offset": offset}

    @app.get("/api/v1/alerts/{alert_id}")
    def get_alert(
        alert_id: Annotated[int, ApiPath(ge=1, le=2**62)],
        user: dict = Depends(get_current_user),
        conn: sqlite3.Connection = Depends(get_db),
    ):
        row = conn.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
        if not row:
            raise HTTPException(404, "告警不存在")
        if user["role"] == "employee" and int(row["user_id"]) != int(user["id"]):
            raise HTTPException(404, "告警不存在")
        return _alert_record(conn, row)

    @app.patch("/api/v1/alerts/{alert_id}/verdict")
    def patch_verdict(
        alert_id: Annotated[int, ApiPath(ge=1, le=2**62)],
        body: VerdictRequest,
        user: dict = Depends(get_current_user),
        conn: sqlite3.Connection = Depends(get_db),
    ):
        if user["role"] == "auditor":
            raise HTTPException(403, "审计员不可处置告警")
        now = _now()
        row = conn.execute("SELECT * FROM alerts WHERE id=?", (alert_id,)).fetchone()
        if not row or (user["role"] == "employee" and int(row["user_id"]) != int(user["id"])):
            raise HTTPException(404, "告警不存在")
        action = body.action
        allowed_actions = {"appeal", "confirm_malicious", "false_positive", "blocklist"}

        if user["role"] == "employee":
            if action != "appeal":
                raise HTTPException(403, "员工仅可提交误报申诉")
            if row["verdict_status"] != "pending":
                raise HTTPException(409, "仅待处置告警可申诉")
            with immediate(conn):
                conn.execute(
                    "UPDATE alerts SET verdict_status='appealed', verdict_reason=?, verdict_at=?, verdict_by=?, updated_at=? WHERE id=?",
                    (body.reason, now, user["id"], now, alert_id),
                )
                audit_mod.append_audit(conn, actor=user["username"], actor_role=user["role"], action="alert.appeal",
                                       target=str(alert_id), detail=body.reason or "")
            return {"id": alert_id, "verdict_status": "appealed", "action": "appeal", "published_rule_version": None}

        # admin：状态机约束——终态（confirmed_malicious / false_positive）不可反复改判；误报不可拉黑
        if action == "appeal":
            raise HTTPException(403, "管理员仅可执行确认恶意、标记误报或一键拉黑")
        cur_status = row["verdict_status"]
        if action in ("confirm_malicious", "false_positive") and cur_status in (
                "confirmed_malicious", "false_positive"):
            raise HTTPException(409, f"告警已处置（{cur_status}），不可重复改判")
        if action == "blocklist" and cur_status == "false_positive":
            raise HTTPException(409, "已标记误报的告警不可拉黑")
        if action in ("confirm_malicious", "false_positive"):
            new_status = "confirmed_malicious" if action == "confirm_malicious" else "false_positive"
            with immediate(conn):
                conn.execute(
                    "UPDATE alerts SET verdict_status=?, verdict_reason=?, verdict_at=?, verdict_by=?, updated_at=? WHERE id=?",
                    (new_status, body.reason, now, user["id"], now, alert_id),
                )
                audit_mod.append_audit(conn, actor=user["username"], actor_role=user["role"],
                                       action=f"alert.{new_status}", target=str(alert_id), detail=body.reason or "")
            return {"id": alert_id, "verdict_status": new_status, "action": action, "published_rule_version": None}

        # blocklist
        entries: list[tuple[str, str]] = []
        if body.blacklist_type or body.blacklist_value:
            if body.blacklist_type not in ("sender_domain", "attachment_sha256") or not body.blacklist_value:
                raise HTTPException(422, "blacklist_type/blacklist_value 非法")
            val = body.blacklist_value.strip().lower() if body.blacklist_type == "sender_domain" else body.blacklist_value.strip()
            if body.blacklist_type == "attachment_sha256" and not (len(val) == 64 and all(c in "0123456789abcdef" for c in val)):
                raise HTTPException(422, "附件 SHA256 必须为 64 位小写十六进制")
            entries.append((body.blacklist_type, val))
        else:
            entries.append(("sender_domain", row["sender_domain"]))
            for att in conn.execute("SELECT sha256 FROM alert_attachments WHERE alert_id=?", (alert_id,)).fetchall():
                entries.append(("attachment_sha256", att["sha256"]))
        # 去重
        seen = set()
        entries = [e for e in entries if not (e in seen or seen.add(e))]

        from .rules_utils import get_current_package as _get_pkg

        with immediate(conn):
            cur_row = get_current_row(conn)
            if not cur_row:
                raise HTTPException(500, "规则包未初始化")
            current = json.loads(cur_row["payload_json"])
            new_bl = json.loads(json.dumps(current["blacklists"]))
            added = 0
            for typ, val in entries:
                bl_key = "sender_domains" if typ == "sender_domain" else "attachment_sha256"
                bucket = new_bl.setdefault(bl_key, [])
                if val not in bucket:
                    bucket.append(val)
                    added += 1
            if added == 0:
                # 黑名单无新增（重复拉黑）：不重复发版，只把告警置 confirmed_malicious
                conn.execute(
                    "UPDATE alerts SET verdict_status='confirmed_malicious', verdict_reason=?, verdict_at=?,"
                    " verdict_by=?, updated_at=? WHERE id=?",
                    (body.reason, now, user["id"], now, alert_id),
                )
                audit_mod.append_audit(conn, actor=user["username"], actor_role=user["role"],
                                       action="alert.blocklist", target=str(alert_id),
                                       detail=f"already_blacklisted; entries={len(entries)}")
                return {"id": alert_id, "verdict_status": "confirmed_malicious", "action": "blocklist",
                        "published_rule_version": None, "retro_tagged_count": 0}
            new_version = bump_patch(cur_row["version"])
            new_pkg = build_package(new_version, current["rules"], new_bl, updated_at=now,
                                    change_note=f"一键拉黑自动发布（告警 {alert_id}）")
            errs = validate_package(new_pkg)
            if errs:
                raise HTTPException(422, "自动发布规则包校验失败: " + errs[0])
            conn.execute("UPDATE rule_versions SET is_current = 0 WHERE is_current = 1")
            conn.execute(
                "INSERT INTO rule_versions (version, sha256, payload_json, change_note, created_by, created_at, is_current)"
                " VALUES (?, ?, ?, ?, ?, ?, 1)",
                (new_version, new_pkg["sha256"], json.dumps(new_pkg, ensure_ascii=False),
                 new_pkg.get("change_note"), user["username"], now),
            )
            conn.execute(
                "UPDATE alerts SET verdict_status='confirmed_malicious', verdict_reason=?, verdict_at=?, verdict_by=?, updated_at=? WHERE id=?",
                (body.reason, now, user["id"], now, alert_id),
            )
            # P1-02 历史回溯重标
            retro_count = 0
            for typ, val in entries:
                if typ == "sender_domain":
                    cands = conn.execute(
                        "SELECT id FROM alerts WHERE sender_domain=? AND id<>? AND verdict_status IN ('pending','appealed')",
                        (val, alert_id),
                    ).fetchall()
                else:
                    cands = conn.execute(
                        "SELECT DISTINCT a.id FROM alerts a JOIN alert_attachments aa ON aa.alert_id=a.id"
                        " WHERE aa.sha256=? AND a.id<>? AND a.verdict_status IN ('pending','appealed')",
                        (val, alert_id),
                    ).fetchall()
                for c in cands:
                    cur = conn.execute(
                        "INSERT OR IGNORE INTO alert_retro_tags (alert_id, blacklist_type, blacklist_value, rule_version, tagged_at, processed)"
                        " VALUES (?, ?, ?, ?, ?, 0)", (int(c["id"]), typ, val, new_version, now))
                    retro_count += cur.rowcount if cur.rowcount and cur.rowcount > 0 else 0
            audit_mod.append_audit(conn, actor=user["username"], actor_role=user["role"], action="alert.blocklist",
                                   target=str(alert_id), detail=f"version={new_version}; entries={len(entries)}; retro={retro_count}")
            audit_mod.append_audit(conn, actor=user["username"], actor_role=user["role"], action="rule.publish",
                                   target=new_version, detail=f"alert {alert_id} blocklist auto publish")
        return {
            "id": alert_id, "verdict_status": "confirmed_malicious", "action": "blocklist",
            "published_rule_version": new_version, "retro_tagged_count": retro_count,
        }

    # ================================================================== 7. rules 管理
    @app.get("/api/v1/rules")
    def get_rules(
        include: str | None = Query(default=None),
        user: dict = Depends(require_role("admin", "auditor")),
        conn: sqlite3.Connection = Depends(get_db),
    ):
        try:
            pkg = get_current_package(conn)
        except RuntimeError:
            raise HTTPException(500, "规则包未初始化")
        if include == "efficacy":
            pkg["efficacy"] = _efficacy(conn, pkg)
        return pkg

    @app.put("/api/v1/rules")
    def put_rules(
        body: Any = Body(...),
        user: dict = Depends(require_role("admin")),
        conn: sqlite3.Connection = Depends(get_db),
    ):
        if not isinstance(body, dict):
            raise HTTPException(422, "请求体必须为 JSON 对象")
        if set(body.keys()) - {"rules", "blacklists", "change_note"}:
            raise HTTPException(422, "请求体包含未声明字段")
        cur = get_current_row(conn)
        if not cur:
            raise HTTPException(500, "规则包未初始化")
        now = _now()
        new_version = bump_patch(cur["version"])
        rules = body.get("rules")
        blacklists = body.get("blacklists")
        change_note = body.get("change_note")
        if change_note is not None and (not isinstance(change_note, str) or len(change_note) > 300):
            raise HTTPException(422, "change_note 非法")
        if not isinstance(rules, list) or not isinstance(blacklists, dict):
            raise HTTPException(422, "rules 必须为数组，blacklists 必须为对象")
        try:
            new_pkg = build_package(new_version, rules, blacklists, updated_at=now, change_note=change_note)
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(422, f"规则包无法规范化摘要: {exc}")
        errs = validate_package(new_pkg)
        if errs:
            raise HTTPException(422, "规则包校验失败: " + "; ".join(errs))
        with immediate(conn):
            conn.execute("UPDATE rule_versions SET is_current = 0 WHERE is_current = 1")
            conn.execute(
                "INSERT INTO rule_versions (version, sha256, payload_json, change_note, created_by, created_at, is_current)"
                " VALUES (?, ?, ?, ?, ?, ?, 1)",
                (new_version, new_pkg["sha256"], json.dumps(new_pkg, ensure_ascii=False), change_note, user["username"], now),
            )
            audit_mod.append_audit(conn, actor=user["username"], actor_role=user["role"], action="rule.publish",
                                   target=new_version, detail=change_note or "")
        return new_pkg

    @app.get("/api/v1/rules/history")
    def rules_history(
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0, le=1_000_000),
        user: dict = Depends(require_role("admin", "auditor")),
        conn: sqlite3.Connection = Depends(get_db),
    ):
        total = int(conn.execute("SELECT COUNT(*) AS n FROM rule_versions").fetchone()["n"])
        rows = conn.execute(
            "SELECT version, sha256, change_note, created_at, created_by FROM rule_versions ORDER BY id DESC LIMIT ? OFFSET ?",
            (limit, offset),
        ).fetchall()
        return {
            "items": [{"version": r["version"], "sha256": r["sha256"], "change_note": r["change_note"],
                       "updated_at": r["created_at"], "actor": r["created_by"]} for r in rows],
            "total": total, "limit": limit, "offset": offset,
        }

    @app.post("/api/v1/rules/rollback")
    def rules_rollback(
        body: RuleRollbackRequest,
        user: dict = Depends(require_role("admin")),
        conn: sqlite3.Connection = Depends(get_db),
    ):
        target = conn.execute("SELECT * FROM rule_versions WHERE version=?", (body.target_version,)).fetchone()
        if not target:
            raise HTTPException(404, "目标历史版本不存在")
        cur = get_current_row(conn)
        if not cur:
            raise HTTPException(500, "规则包未初始化")
        target_pkg = json.loads(target["payload_json"])
        now = _now()
        new_version = bump_patch(cur["version"])
        change_note = body.change_note if body.change_note is not None else f"回滚至 {body.target_version}"
        new_pkg = build_package(new_version, target_pkg["rules"], target_pkg["blacklists"], updated_at=now,
                                change_note=change_note)
        errs = validate_package(new_pkg)
        if errs:
            raise HTTPException(422, "回滚规则包校验失败: " + "; ".join(errs))
        with immediate(conn):
            conn.execute("UPDATE rule_versions SET is_current = 0 WHERE is_current = 1")
            conn.execute(
                "INSERT INTO rule_versions (version, sha256, payload_json, change_note, created_by, created_at, is_current)"
                " VALUES (?, ?, ?, ?, ?, ?, 1)",
                (new_version, new_pkg["sha256"], json.dumps(new_pkg, ensure_ascii=False), change_note, user["username"], now),
            )
            audit_mod.append_audit(conn, actor=user["username"], actor_role=user["role"], action="rule.rollback",
                                   target=new_version, detail=f"target={body.target_version}")
        return new_pkg

    # ================================================================== 8. stats overview
    @app.get("/api/v1/stats/overview")
    def stats_overview(
        include: str | None = Query(default=None),
        user: dict = Depends(get_current_user),
        conn: sqlite3.Connection = Depends(get_db),
    ):
        scope_user = int(user["id"]) if user["role"] == "employee" else None
        out = _stats_overview(conn, scope_user)
        if include == "campaigns":
            out["campaigns"] = _campaigns_payload(conn, scope_user)
        return out

    # ================================================================== 9. audit
    @app.get("/api/v1/audit/logs")
    def audit_logs(
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0, le=1_000_000),
        user: dict = Depends(require_role("auditor")),
        conn: sqlite3.Connection = Depends(get_db),
    ):
        total = int(conn.execute("SELECT COUNT(*) AS n FROM audit_logs").fetchone()["n"])
        rows = conn.execute(
            "SELECT seq_id, ts, actor, actor_role, action, target, detail, prev_hash, entry_hash"
            " FROM audit_logs ORDER BY seq_id ASC LIMIT ? OFFSET ?", (limit, offset)
        ).fetchall()
        return {"items": [dict(r) for r in rows], "total": total, "limit": limit, "offset": offset}

    @app.get("/api/v1/audit/anchor")
    def audit_anchor(
        user: dict = Depends(require_role("auditor")),
        conn: sqlite3.Connection = Depends(get_db),
    ):
        seq, entry = audit_mod.latest(conn)
        now = _now()
        if seq > 0:
            with immediate(conn):
                conn.execute(
                    "INSERT INTO audit_anchors (seq_id, entry_hash, exported_by, exported_at) VALUES (?, ?, ?, ?)",
                    (seq, entry, user["username"], now),
                )
        return {"seq_id": seq, "entry_hash": entry, "exported_at": now}

    @app.post("/api/v1/audit/verify")
    def audit_verify(
        body: AuditVerifyRequest | None = Body(default=None),
        user: dict = Depends(require_role("auditor")),
        conn: sqlite3.Connection = Depends(get_db),
    ):
        seq = body.seq_id if body else None
        h = body.entry_hash if body else None
        if (seq is None) != (h is None):
            raise HTTPException(422, "seq_id 与 entry_hash 必须成对提供（只给一半会跳过锚点比对）")
        return audit_mod.verify_chain(conn, anchor_seq=seq, anchor_hash=h)

    # ================================================================== 10. 评测报告
    @app.get("/api/v1/evaluation/report")
    def evaluation_report(user: dict = Depends(get_current_user)):
        """返回 sandbox-eval/evaluation-report.json 的内容；文件缺失时 available=false。"""
        path = EVALUATION_REPORT_PATH
        if not path.exists():
            return {"available": False, "detail": "评测报告尚未生成（缺少 evaluation-report.json）"}
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:  # noqa: BLE001
            return {"available": False, "detail": "评测报告无法解析（文件损坏或格式不对）"}
        if not isinstance(data, dict):
            return {"available": False, "detail": "评测报告格式异常"}
        out = dict(data)
        out["available"] = True
        return out

    # static hosting for built web-ui (optional)
    dist = Path(__file__).resolve().parents[2] / "web-ui" / "dist"
    if dist.exists():
        from fastapi.staticfiles import StaticFiles
        app.mount("/assets", StaticFiles(directory=str(dist / "assets")), name="assets")

        @app.get("/{full_path:path}")
        def spa(full_path: str):
            if full_path.startswith("api/"):
                raise HTTPException(404, "Not Found")
            index = dist / "index.html"
            if index.exists():
                return Response(content=index.read_text(encoding="utf-8"), media_type="text/html")
            raise HTTPException(404, "Not Found")

    return app


app = create_app()
