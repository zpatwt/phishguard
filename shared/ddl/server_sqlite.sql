-- PhishGuard 平台数据库（服务端 SQLite，WAL；数据访问层预留迁移 PostgreSQL/MySQL）
-- 来源：D3 详细设计 §3.2；D2 需求规格说明书 v4.0 §2.4 / §3.5
-- 红线：本库不存储邮件正文、主题原文/哈希、真实明文邮箱、原始附件及原文件名、低危邮件域名、明文密码或明文 Token。
-- 所有时间字段为 ISO-8601 带时区字符串；所有哈希为 64 位小写十六进制。

PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS schema_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- 账号：角色与状态变更仅通过运维脚本执行，并写入 audit_logs
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT    NOT NULL UNIQUE,
    password_hash TEXT    NOT NULL,
    display_name  TEXT    NOT NULL,
    role          TEXT    NOT NULL CHECK (role IN ('employee', 'admin', 'auditor')),
    is_active     INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    created_at    TEXT    NOT NULL,
    updated_at    TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_users_role ON users (role);

-- Agent Token：只存 sha256(明文)，client_id 服务端生成且全局唯一
CREATE TABLE IF NOT EXISTS agent_tokens (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      INTEGER NOT NULL REFERENCES users (id),
    client_id    TEXT    NOT NULL UNIQUE CHECK (length(client_id) BETWEEN 3 AND 64),
    label        TEXT,
    token_sha256 TEXT    NOT NULL UNIQUE CHECK (length(token_sha256) = 64),
    revoked      INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1)),
    revoked_at   TEXT,
    created_at   TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_agent_tokens_user ON agent_tokens (user_id, revoked);

-- 脱敏告警：payload_json 为符合 alert.schema.json 的完整脱敏载荷（冗余列用于查询与统计）
CREATE TABLE IF NOT EXISTS alerts (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id             INTEGER NOT NULL REFERENCES users (id),
    client_id           TEXT    NOT NULL,
    idempotency_key     TEXT    NOT NULL CHECK (length(idempotency_key) = 71),
    local_case_id       TEXT    NOT NULL,
    schema_version      TEXT    NOT NULL DEFAULT '1.0',
    rule_bundle_version TEXT    NOT NULL,
    ingest_source       TEXT    NOT NULL CHECK (ingest_source IN ('imap_idle', 'imap_poll', 'eml_import')),
    received_hour       TEXT    NOT NULL,
    scanned_at          TEXT    NOT NULL,
    sender_domain       TEXT    NOT NULL,
    reply_to_domain     TEXT,
    subject_length      INTEGER NOT NULL DEFAULT 0 CHECK (subject_length BETWEEN 0 AND 2000),
    risk_level          TEXT    NOT NULL CHECK (risk_level IN ('MEDIUM', 'HIGH')),
    risk_score          INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    sum_weights         INTEGER NOT NULL CHECK (sum_weights >= 0),
    override_floor      INTEGER NOT NULL DEFAULT 0 CHECK (override_floor BETWEEN 0 AND 100),
    verdict_status      TEXT    NOT NULL DEFAULT 'pending'
                        CHECK (verdict_status IN ('pending', 'appealed', 'confirmed_malicious', 'false_positive')),
    verdict_reason      TEXT,
    verdict_at          TEXT,
    verdict_by          INTEGER REFERENCES users (id),
    payload_json        TEXT    NOT NULL,
    created_at          TEXT    NOT NULL,
    updated_at          TEXT    NOT NULL,
    UNIQUE (client_id, idempotency_key),
    CHECK (verdict_status <> 'confirmed_malicious' OR override_floor >= 0)
);

CREATE INDEX IF NOT EXISTS idx_alerts_user_created ON alerts (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts (verdict_status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_sender_domain ON alerts (sender_domain);
CREATE INDEX IF NOT EXISTS idx_alerts_risk_level ON alerts (risk_level);
CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts (created_at);

-- 告警证据（由 payload_json 展平，支撑 5 维分布与规则效能统计）
CREATE TABLE IF NOT EXISTS alert_evidences (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id       INTEGER NOT NULL REFERENCES alerts (id) ON DELETE CASCADE,
    rule_id        TEXT    NOT NULL,
    dimension      TEXT    NOT NULL CHECK (dimension IN ('identity_auth', 'lookalike_domain', 'phishing_url', 'attachment_magic', 'blacklist_bait')),
    weight         INTEGER NOT NULL CHECK (weight >= 0),
    override_floor INTEGER CHECK (override_floor IS NULL OR override_floor BETWEEN 0 AND 100),
    summary        TEXT    NOT NULL CHECK (length(summary) BETWEEN 1 AND 120),
    UNIQUE (alert_id, rule_id)
);

CREATE INDEX IF NOT EXISTS idx_alert_evidences_rule ON alert_evidences (rule_id, alert_id);
CREATE INDEX IF NOT EXISTS idx_alert_evidences_dimension ON alert_evidences (dimension, alert_id);

-- 告警附件脱敏元数据（支撑附件 黑名单 回溯重标）
CREATE TABLE IF NOT EXISTS alert_attachments (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id             INTEGER NOT NULL REFERENCES alerts (id) ON DELETE CASCADE,
    ext_declared         TEXT    NOT NULL,
    magic_family         TEXT    NOT NULL,
    double_ext           INTEGER NOT NULL CHECK (double_ext IN (0, 1)),
    zip_suspicious_entry INTEGER NOT NULL CHECK (zip_suspicious_entry IN (0, 1)),
    size_bytes           INTEGER NOT NULL CHECK (size_bytes >= 0),
    sha256               TEXT    NOT NULL CHECK (length(sha256) = 64),
    UNIQUE (alert_id, sha256)
);

CREATE INDEX IF NOT EXISTS idx_alert_attachments_sha ON alert_attachments (sha256, alert_id);

-- 每日扫描计数：按 (client_id, date) 幂等覆盖更新；不含任何域名
CREATE TABLE IF NOT EXISTS daily_scan_stats (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    client_id     TEXT    NOT NULL,
    user_id       INTEGER NOT NULL REFERENCES users (id),
    date          TEXT    NOT NULL CHECK (length(date) = 10),
    scanned_total INTEGER NOT NULL CHECK (scanned_total >= 0),
    low           INTEGER NOT NULL CHECK (low >= 0),
    medium        INTEGER NOT NULL CHECK (medium >= 0),
    high          INTEGER NOT NULL CHECK (high >= 0),
    updated_at    TEXT    NOT NULL,
    UNIQUE (client_id, date),
    CHECK (scanned_total = low + medium + high)
);

CREATE INDEX IF NOT EXISTS idx_daily_scan_stats_user_date ON daily_scan_stats (user_id, date);
CREATE INDEX IF NOT EXISTS idx_daily_scan_stats_date ON daily_scan_stats (date);

-- 规则版本：全部历史快照保留；is_current 部分唯一索引保证仅一个当前版本
CREATE TABLE IF NOT EXISTS rule_versions (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    version      TEXT    NOT NULL UNIQUE CHECK (version GLOB 'v[0-9]*.[0-9]*.[0-9]*'),
    sha256       TEXT    NOT NULL CHECK (length(sha256) = 64),
    payload_json TEXT    NOT NULL,
    change_note  TEXT,
    created_by   TEXT    NOT NULL,
    created_at   TEXT    NOT NULL,
    is_current   INTEGER NOT NULL DEFAULT 0 CHECK (is_current IN (0, 1))
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_rule_versions_current ON rule_versions (is_current) WHERE is_current = 1;

-- 审计哈希链：仅追加；写入使用 BEGIN IMMEDIATE 强串行化
CREATE TABLE IF NOT EXISTS audit_logs (
    seq_id     INTEGER PRIMARY KEY,
    ts         TEXT    NOT NULL,
    actor      TEXT    NOT NULL,
    actor_role TEXT    NOT NULL CHECK (actor_role IN ('employee', 'admin', 'auditor', 'system')),
    action     TEXT    NOT NULL,
    target     TEXT    NOT NULL,
    detail     TEXT    NOT NULL DEFAULT '',
    prev_hash  TEXT    NOT NULL CHECK (length(prev_hash) = 64),
    entry_hash TEXT    NOT NULL UNIQUE CHECK (length(entry_hash) = 64)
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_action ON audit_logs (action, seq_id);

-- 审计锚点导出记录（离线留存的锚点快照）
CREATE TABLE IF NOT EXISTS audit_anchors (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    seq_id      INTEGER NOT NULL REFERENCES audit_logs (seq_id),
    entry_hash  TEXT    NOT NULL,
    exported_by TEXT    NOT NULL,
    exported_at TEXT    NOT NULL
);

-- P1-01 跨端同源战役聚类
CREATE TABLE IF NOT EXISTS campaigns (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    signature          TEXT    NOT NULL UNIQUE,
    sender_domain      TEXT    NOT NULL,
    title              TEXT    NOT NULL,
    attachment_sha256  TEXT,
    bait_tags_json     TEXT    NOT NULL DEFAULT '[]',
    window_start       TEXT    NOT NULL,
    window_end         TEXT    NOT NULL,
    alert_count        INTEGER NOT NULL DEFAULT 0,
    affected_users     INTEGER NOT NULL DEFAULT 0,
    first_seen         TEXT    NOT NULL,
    last_seen          TEXT    NOT NULL,
    created_at         TEXT    NOT NULL,
    updated_at         TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_campaigns_last_seen ON campaigns (last_seen DESC);

CREATE TABLE IF NOT EXISTS campaign_alerts (
    campaign_id INTEGER NOT NULL REFERENCES campaigns (id) ON DELETE CASCADE,
    alert_id    INTEGER NOT NULL REFERENCES alerts (id) ON DELETE CASCADE,
    PRIMARY KEY (campaign_id, alert_id)
);

CREATE INDEX IF NOT EXISTS idx_campaign_alerts_alert ON campaign_alerts (alert_id);

-- P1-02 一键拉黑历史回溯重标
CREATE TABLE IF NOT EXISTS alert_retro_tags (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id        INTEGER NOT NULL REFERENCES alerts (id) ON DELETE CASCADE,
    blacklist_type  TEXT    NOT NULL CHECK (blacklist_type IN ('sender_domain', 'attachment_sha256')),
    blacklist_value TEXT    NOT NULL,
    rule_version    TEXT    NOT NULL,
    tagged_at       TEXT    NOT NULL,
    processed       INTEGER NOT NULL DEFAULT 0 CHECK (processed IN (0, 1)),
    UNIQUE (alert_id, blacklist_type, blacklist_value)
);

CREATE INDEX IF NOT EXISTS idx_alert_retro_tags_pending ON alert_retro_tags (processed, tagged_at);

-- 登录防爆破限流窗口（同 IP 或同账号短时高频失败触发 429）
CREATE TABLE IF NOT EXISTS login_throttle (
    bucket_key   TEXT    PRIMARY KEY,
    window_start TEXT    NOT NULL,
    failures     INTEGER NOT NULL DEFAULT 0 CHECK (failures >= 0),
    locked_until TEXT
);
