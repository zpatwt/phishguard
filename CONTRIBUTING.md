# Contributing to PhishGuard

Thanks for your interest in PhishGuard! This guide covers the conventions we follow.

## Ground rules

- **`shared/` is the single source of truth.** Schemas, `rules.json`, OpenAPI, DDL and the state-machine / RBAC / dirty-data documents define the contract; if a doc and the contract disagree, the contract wins.
- **Never break the three red lines** — original email never leaves the endpoint, low-risk mail is counted locally only, detection stays fully white-box.
- **Small, focused changes.** One topic per PR; don't mix refactoring with behaviour changes.
- **Match the existing numbering and wording** (`5 维 21 条`, `DG-01~06`, `P1-01~03`, `pending → appealed / confirmed_malicious / false_positive`, …).

## Development setup

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e ./client-agent -e ./server-api
(cd web-ui && npm install && npm run build)

./scripts/start-dev.sh          # → http://127.0.0.1:8000
```

Frontend standalone: `cd web-ui && npm run dev` (Vite proxies `/api` to `127.0.0.1:8000`).

## Before opening a PR

- [ ] Contract checks pass:

  ```bash
  .venv/bin/python shared/tests/validate.py
  .venv/bin/python shared/tests/validate_ddl.py
  .venv/bin/python shared/tests/validate_openapi.py
  .venv/bin/python sandbox-eval/generate_dataset.py --check
  ```

- [ ] Tests pass: `(cd client-agent && ../.venv/bin/python -m pytest -q)` → 123 passed; `(cd server-api && ../.venv/bin/python -m pytest -q)` → 22 passed.
- [ ] Evaluation still reproduces: `.venv/bin/python sandbox-eval/run_evaluation.py` → TP=20, FN=0, FP=0, TN=10.
- [ ] Smoke: `./scripts/start-dev.sh` starts, `http://127.0.0.1:8000` accepts login.

## Editing the whiteboard diagrams

The two architecture diagrams are drawn in GenOffice (`.whiteboard` → SVG → PNG).
`scripts/render_whiteboard.py` renders a `.whiteboard` JSON to SVG without the GUI:

```bash
python3 scripts/render_whiteboard.py path/to/board.whiteboard /tmp/out.svg
rsvg-convert -w 2470 -o docs/assets/phishguard-functional-architecture.png /tmp/out.svg
```

## Commit messages

We use a light Conventional-Commits style — `feat:`, `fix:`, `docs:`, `tools:`, `test:`.
Example: `docs: D3 §2.1 引用手绘功能/技术架构图；修正 D4 用例计数`.

## Reporting issues

- Bugs / feature requests: open a GitHub Issue with steps to reproduce and expected vs actual behaviour.
- Security problems: **do not** open a public issue — see [SECURITY.md](./SECURITY.md).
