# PhishGuard — developer shortcuts
# Usage: make help
.PHONY: help install build-web run validate test eval clean

SHELL := /bin/bash
PY := .venv/bin/python

help:
	@echo "PhishGuard Make targets:"
	@echo "  make install    创建 .venv 并安装 client-agent / server-api（editable）"
	@echo "  make build-web  构建 Web 前端（web-ui/dist）"
	@echo "  make run        一键启动（./scripts/start-dev.sh）→ http://127.0.0.1:8000"
	@echo "  make validate   契约校验（Schema / DDL / OpenAPI / 评测集）"
	@echo "  make test       validate + 两端 pytest（130 项）"
	@echo "  make eval       32 封标准评测集端到端评测"
	@echo "  make clean      清理构建与缓存产物（不动 .venv）"

install:
	python3 -m venv .venv
	$(PY) -m pip install -q --upgrade pip
	$(PY) -m pip install -q -e ./client-agent -e ./server-api

build-web:
	cd web-ui && npm install --no-audit --no-fund && npm run build

run:
	./scripts/start-dev.sh

validate:
	$(PY) shared/tests/validate.py
	$(PY) shared/tests/validate_ddl.py
	$(PY) shared/tests/validate_openapi.py
	$(PY) sandbox-eval/generate_dataset.py --check

test: validate
	cd client-agent && ../$(PY) -m pytest -q
	cd server-api && ../$(PY) -m pytest -q

eval:
	$(PY) sandbox-eval/run_evaluation.py --out sandbox-eval/evaluation-report.json

clean:
	rm -rf .pytest_cache .ruff_cache
	find client-agent server-api shared sandbox-eval -type d -name __pycache__ -prune -exec rm -rf {} +
	rm -rf web-ui/dist
