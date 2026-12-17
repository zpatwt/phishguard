"""运行配置与路径。"""
from __future__ import annotations

import os
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SHARED_DIR = Path(os.environ.get("PHISHGUARD_SHARED_DIR", str(REPO_ROOT / "shared")))
SCHEMAS_DIR = SHARED_DIR / "schemas"
OPENAPI_PATH = SHARED_DIR / "openapi.yaml"
DEFAULT_RULES_PATH = SHARED_DIR / "rules.json"
SERVER_DDL_PATH = SHARED_DIR / "ddl" / "server_sqlite.sql"
EVALUATION_REPORT_PATH = Path(
    os.environ.get("PHISHGUARD_EVALUATION_REPORT", str(REPO_ROOT / "sandbox-eval" / "evaluation-report.json"))
)
DEFAULT_DB_PATH = Path(os.environ.get("PHISHGUARD_DB", str(REPO_ROOT / "server-api" / "data" / "phishguard.db")))
JWT_SECRET = os.environ.get("PHISHGUARD_JWT_SECRET", "dev-only-change-me-in-production-please-32bytes")
JWT_TTL_SECONDS = 7200
LOGIN_WINDOW_SECONDS = 900
LOGIN_MAX_FAILURES = 10
LOGIN_LOCK_SECONDS = 900
RULE_VERSION_DEFAULT = "v1.0.0"
SCHEMA_VERSION = "1.0"
