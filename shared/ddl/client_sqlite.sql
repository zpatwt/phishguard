-- PhishGuard 客户端本地 SQLite 物理结构（WAL）
-- 来源：D3 详细设计 §3.1；D2 需求规格说明书 v4.0 §2.3 / §3.1
-- 红线：本库绝对不存储邮件正文、HTML 原文、主题原文、真实明文邮箱、原始附件及原始文件名、邮箱授权码。
-- 所有时间字段为 ISO-8601 带时区字符串；所有哈希为 64 位小写十六进制。

PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS schema_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- 4+2 队列：队列只存元数据与定位信息，不存原文
CREATE TABLE IF NOT EXISTS mail_queue (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    local_mail_hash  TEXT    NOT NULL UNIQUE
                     CHECK (length(local_mail_hash) = 64 AND local_mail_hash NOT GLOB '*[^0-9a-f]*'),
    local_case_id    TEXT    UNIQUE,
    account_alias    TEXT    NOT NULL,
    ingest_source    TEXT    NOT NULL CHECK (ingest_source IN ('imap_idle', 'imap_poll', 'eml_import')),
    priority         INTEGER NOT NULL DEFAULT 2 CHECK (priority IN (1, 2)),
    state            TEXT    NOT NULL
                     CHECK (state IN ('PENDING', 'SCANNED', 'QUEUED', 'REPORTED', 'BLOCKED', 'FAILED')),
    fail_stage       TEXT    CHECK (fail_stage IS NULL OR fail_stage IN ('PARSE', 'REPORT')),
    retry_count      INTEGER NOT NULL DEFAULT 0 CHECK (retry_count >= 0),
    next_retry_at    TEXT,
    folder           TEXT,
    uidvalidity      INTEGER,
    uid              INTEGER,
    eml_path         TEXT,
    message_id       TEXT,
    received_hour    TEXT,
    scanned_at       TEXT,
    risk_score       INTEGER CHECK (risk_score IS NULL OR risk_score BETWEEN 0 AND 100),
    risk_level       TEXT    CHECK (risk_level IS NULL OR risk_level IN ('LOW', 'MEDIUM', 'HIGH')),
    queued_payload   TEXT,
    blocked_stage    TEXT    CHECK (blocked_stage IS NULL OR blocked_stage IN ('L1', 'L2', 'L3')),
    blocked_reason   TEXT,
    counted          INTEGER NOT NULL DEFAULT 0 CHECK (counted IN (0, 1)),
    created_at       TEXT    NOT NULL,
    updated_at       TEXT    NOT NULL,
    CHECK (state <> 'BLOCKED' OR blocked_stage IS NOT NULL),
    CHECK (state <> 'QUEUED' OR queued_payload IS NOT NULL),
    CHECK (state <> 'FAILED' OR fail_stage IS NOT NULL),
    CHECK (ingest_source <> 'eml_import' OR eml_path IS NOT NULL)
);

CREATE INDEX IF NOT EXISTS idx_mail_queue_state_priority
    ON mail_queue (state, priority, created_at);
CREATE INDEX IF NOT EXISTS idx_mail_queue_case
    ON mail_queue (local_case_id);
CREATE INDEX IF NOT EXISTS idx_mail_queue_retry
    ON mail_queue (state, next_retry_at);

-- 本机定位映射：仅本地保存，绝不上传；隔离移动后更新 (folder, uidvalidity, uid)
CREATE TABLE IF NOT EXISTS local_cases (
    local_case_id   TEXT PRIMARY KEY
                    CHECK (local_case_id GLOB 'PG-[A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9]-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]-[0-9][0-9][0-9][0-9]'),
    local_mail_hash TEXT NOT NULL UNIQUE
                    REFERENCES mail_queue (local_mail_hash) ON DELETE CASCADE,
    account_alias   TEXT NOT NULL,
    ingest_source   TEXT NOT NULL CHECK (ingest_source IN ('imap_idle', 'imap_poll', 'eml_import')),
    folder          TEXT,
    uidvalidity     INTEGER,
    uid             INTEGER,
    eml_path        TEXT,
    message_id      TEXT,
    received_hour   TEXT NOT NULL,
    scanned_at      TEXT NOT NULL,
    risk_score      INTEGER NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    risk_level      TEXT NOT NULL CHECK (risk_level IN ('LOW', 'MEDIUM', 'HIGH')),
    evidences_json  TEXT NOT NULL,
    is_quarantined  INTEGER NOT NULL DEFAULT 0 CHECK (is_quarantined IN (0, 1)),
    updated_at      TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_local_cases_location
    ON local_cases (folder, uidvalidity, uid);
CREATE INDEX IF NOT EXISTS idx_local_cases_scanned
    ON local_cases (scanned_at);

-- 定位号当日序号分配（4 位序号，0001~9999）
CREATE TABLE IF NOT EXISTS case_serial (
    day      TEXT PRIMARY KEY CHECK (length(day) = 8 AND day NOT GLOB '*[^0-9]*'),
    last_seq INTEGER NOT NULL CHECK (last_seq BETWEEN 0 AND 9999)
);

-- IMAP 水位：按 (账号别名, 文件夹) 记录 UIDVALIDITY 与最后处理 UID
CREATE TABLE IF NOT EXISTS imap_watermarks (
    account_alias TEXT    NOT NULL,
    folder        TEXT    NOT NULL,
    uidvalidity   INTEGER NOT NULL,
    last_uid      INTEGER NOT NULL DEFAULT 0 CHECK (last_uid >= 0),
    updated_at    TEXT    NOT NULL,
    PRIMARY KEY (account_alias, folder)
);

-- 本地每日扫描计数（低危不逐封上报，只按天汇总）
CREATE TABLE IF NOT EXISTS daily_local_counts (
    date          TEXT    PRIMARY KEY CHECK (length(date) = 10),
    scanned_total INTEGER NOT NULL DEFAULT 0 CHECK (scanned_total >= 0),
    low           INTEGER NOT NULL DEFAULT 0 CHECK (low >= 0),
    medium        INTEGER NOT NULL DEFAULT 0 CHECK (medium >= 0),
    high          INTEGER NOT NULL DEFAULT 0 CHECK (high >= 0),
    updated_at    TEXT    NOT NULL,
    reported_at   TEXT,
    CHECK (scanned_total = low + medium + high)
);

-- 规则包缓存（单行表，原子替换）
CREATE TABLE IF NOT EXISTS rule_cache (
    id           INTEGER PRIMARY KEY CHECK (id = 1),
    version      TEXT    NOT NULL,
    sha256       TEXT    NOT NULL CHECK (length(sha256) = 64),
    etag         TEXT    NOT NULL,
    payload_json TEXT    NOT NULL,
    updated_at   TEXT    NOT NULL
);

-- 客户端敏感配置只存钥匙串引用键名，不存任何密钥/授权码明文
CREATE TABLE IF NOT EXISTS keychain_refs (
    name     TEXT PRIMARY KEY,
    keyring_service TEXT NOT NULL,
    keyring_account TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
