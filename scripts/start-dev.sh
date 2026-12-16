#!/usr/bin/env bash
# PhishGuard 本地一键启动脚本：建环境 -> 构建前端 -> 初始化/补齐演示数据 -> 启动服务端。
# 仅用于本地开发与演示；生产部署请显式设置 PHISHGUARD_JWT_SECRET 与强密码。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PYTHON_BIN="${PYTHON_BIN:-python3}"
VENV="$ROOT/.venv"
if [ ! -x "$VENV/bin/python" ]; then
  echo "[1/5] 创建虚拟环境 .venv"
  "$PYTHON_BIN" -m venv "$VENV"
fi
PY="$VENV/bin/python"

echo "[2/5] 安装 Python 包（client-agent / server-api，editable）"
"$PY" -m pip install -q --upgrade pip >/dev/null 2>&1 || true
"$PY" -m pip install -q -e ./client-agent -e ./server-api

echo "[3/5] 构建 Web 前端（已构建则跳过，可用 REBUILD_WEB=1 强制重建）"
if [ ! -f "$ROOT/web-ui/dist/index.html" ] || [ "${REBUILD_WEB:-0}" = "1" ]; then
  (cd "$ROOT/web-ui" && npm install --no-audit --no-fund && npm run build)
fi

if [ -z "${PG_AUDITOR_PASSWORD:-}" ]; then AUDITOR_PW="auditor123"; else AUDITOR_PW="$PG_AUDITOR_PASSWORD"; fi
if [ -z "${PG_ADMIN_PASSWORD:-}" ]; then ADMIN_PW="admin123"; else ADMIN_PW="$PG_ADMIN_PASSWORD"; fi
if [ -z "${PG_EMPLOYEE_PASSWORD:-}" ]; then EMPLOYEE_PW="alice123"; else EMPLOYEE_PW="$PG_EMPLOYEE_PASSWORD"; fi
if [ -z "${PG_EMPLOYEE2_PASSWORD:-}" ]; then EMPLOYEE2_PW="bob123"; else EMPLOYEE2_PW="$PG_EMPLOYEE2_PASSWORD"; fi

DATA_DIR="${PHISHGUARD_DATA_DIR:-$ROOT/server-api/data}"
DB="${PHISHGUARD_DB:-$DATA_DIR/phishguard.db}"
mkdir -p "$(dirname "$DB")"

echo "[4/5] 初始化/补齐演示账号与默认规则包"
"$VENV/bin/phishguard-admin" --db "$DB" seed \
  --auditor-password "$AUDITOR_PW" \
  --admin-password "$ADMIN_PW" \
  --employee-password "$EMPLOYEE_PW" \
  --employee2-password "$EMPLOYEE2_PW"

if [ -z "${PHISHGUARD_JWT_SECRET:-}" ]; then
  SECRET_FILE="$DATA_DIR/.jwt_secret"
  if [ ! -f "$SECRET_FILE" ]; then
    "$PY" -c 'import secrets; print(secrets.token_urlsafe(48))' > "$SECRET_FILE"
    chmod 600 "$SECRET_FILE"
  fi
  PHISHGUARD_JWT_SECRET="$(cat "$SECRET_FILE")"
  export PHISHGUARD_JWT_SECRET
fi
export PHISHGUARD_DB="$DB"

PORT="${PORT:-8000}"
echo "[5/5] 启动服务: http://127.0.0.1:${PORT}"
echo "     演示账号（可用 PG_*_PASSWORD 环境变量覆盖，仅首次 seed 生效）："
echo "     审计员 auditor / ${AUDITOR_PW}"
echo "     管理员 admin   / ${ADMIN_PW}"
echo "     员工   alice   / ${EMPLOYEE_PW}"
echo "     员工   bob     / ${EMPLOYEE2_PW}"
exec "$VENV/bin/uvicorn" app.main:app --app-dir "$ROOT/server-api" --host 127.0.0.1 --port "$PORT"
