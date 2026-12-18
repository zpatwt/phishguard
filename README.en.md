<div align="center">

# 🛡️ PhishGuard

**Enterprise Email Security & Anti-Phishing** · endpoint detection × platform triage × white-box rules × tamper-evident audit

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)
![Vue 3](https://img.shields.io/badge/Vue-3.5-42b883?logo=vuedotjs&logoColor=white)
![pytest](https://img.shields.io/badge/pytest-145%20passed-2ea44f)
![Eval](https://img.shields.io/badge/eval-20%2F20%20detection-2ea44f)
![License](https://img.shields.io/badge/License-MIT-lightgrey)
[![CI](https://github.com/zpatwt/phishguard/actions/workflows/ci.yml/badge.svg)](https://github.com/zpatwt/phishguard/actions/workflows/ci.yml)

[⚡ Quick Start](#-quick-start) · [📸 Screenshots](#-screenshots) · [📈 Evaluation](#-evaluation) · [📚 Documentation](#-documentation) · [🤝 Contributing](#-contributing) · [简体中文](./README.md)

</div>

PhishGuard is an email security and anti-phishing system for enterprise mailboxes. It covers the full loop — **endpoint detection → alert reporting → platform triage → rule operations → posture dashboard → tamper-evident audit**. The system consists of a local Client Agent, a Server API and a Web management console. Detection is fully white-box: 5 dimensions, 21 deterministic rules. Architecture diagrams and detailed design: [D3 详细设计说明书](docs/D3-详细设计说明书.md).

> 📖 The canonical documentation (D1–D4, contracts) is written in Chinese; see [Documentation](#-documentation).

## 📸 Screenshots

<p align="center">
  <img src="./docs/assets/screenshot-dashboard.png" alt="PhishGuard security dashboard" width="100%" />
</p>
<p align="center"><sub><b>Security dashboard</b> · live status · 7-day scan / alert trend · 5-dimension attack distribution · campaigns</sub></p>

<p align="center">
  <img src="./docs/assets/screenshot-alerts.png" alt="PhishGuard alert center" width="100%" />
</p>
<p align="center"><sub><b>Alert center</b> · filter by severity / status / sender domain · evidence and disposition</sub></p>


## 📊 At a Glance

| | |
| --- | --- |
| Detection rules | 5 dimensions · 21 white-box rules · deterministic scoring |
| Tests | pytest 145 (client 123 / server 22) + 4 contract validators |
| Evaluation set | 32 emails (20 malicious / 10 normal / 2 malformed) · 20/20 detected · 0/10 false positives |
| API | 9 groups · 17 paths · 20 operations (OpenAPI 3.1) |
| Data model | client SQLite 8 tables · platform 14 tables (WAL) |
| Delivery | one command: `./scripts/start-dev.sh` |

## 🎯 Why PhishGuard

- **Privacy by architecture** — parsing, detection and scoring happen in the endpoint's memory; the platform only receives desensitised indicators;
- **White-box & re-computable** — 21 deterministic rules with weighted scoring and evidence templates; every hit can be re-verified rule by rule;
- **End-to-end loop** — endpoint detection → reporting → platform triage → one-click blocklist → hot rule sync;
- **Lightweight** — single-process FastAPI + SQLite WAL, static frontend served from the same origin, no Redis / MQ / Nginx.

## ✨ Features

| Feature | Description |
| --- | --- |
| 🔍 **5-dimension, 21-rule white-box detection** | identity/auth alignment · lookalike domain · phishing URL · attachment magic · blacklist & bait; deterministic scoring with per-rule evidence |
| 🔒 **Original email never leaves the endpoint** | body, subject, plaintext addresses and raw attachments stay in endpoint memory — never uploaded, stored or logged |
| 🚧 **Egress Guard** | three-layer Fail-Closed check: JSON Schema whitelist → evidence template → sensitive-content blacklist; 6 dirty-data classes `DG-01~06` blocked locally |
| 📍 **Case serial lookup** | serial `PG-XXXX-YYYYMMDD-NNNN`; `phishguard lookup` traces the local evidence chain and original mail location |
| ⚡ **One-click blocklist & retro-tagging** | blacklist + new rule version + retroactive re-tagging of historical alerts in one transaction (P1-02) |
| 🧩 **Cross-end campaign clustering** | group alerts by sender domain / attachment hash / bait tags and count affected users (P1-01) |
| 📊 **Security dashboard** | KPI cards · 7-day trend · 5-dimension attack distribution · campaigns · rule efficacy (P1-03) |
| 🔗 **Audit hash chain** | append-only SHA-256 chain (`prev_hash`), anchor export, full-chain / anchor verification — detects tampering, missing rows, truncation and re-hashing |
| 👥 **RBAC separation of duties** | employee / security admin / auditor, data visibility scoped by role |
| 🧪 **Standard evaluation set** | 32 emails = 20 malicious + 10 normal + 2 malformed; `v1.0.0` rule pack: TP=20, FN=0, FP=0, TN=10 · rule coverage 21/21 |
| 🚀 **One-command start** | `./scripts/start-dev.sh` — venv, deps, frontend build, seed, serve; open `http://127.0.0.1:8000` |

## 🧱 Three Security Red Lines

1. **Original email never leaves the endpoint**: body, subject, plaintext addresses, raw attachments and filenames never leave the endpoint — not uploaded, not stored in the platform DB, not logged;
2. **Low-risk stays local**: low-risk mail is only counted locally per day; the platform receives numbers only, no domains;
3. **White-box detection**: 5 dimensions × 21 rules (`identity_auth`, `lookalike_domain`, `phishing_url`, `attachment_magic`, `blacklist_bait`) — deterministic weighted scoring, evidence chain traceable rule by rule, no black-box model.

## 🏗️ Tech Stack

```
Client Agent   Python 3.13 · imaplib · sqlite3 (WAL) · jsonschema · tldextract · rapidfuzz · confusable-homoglyphs
Server API     FastAPI · Uvicorn · SQLite (WAL) · bcrypt · PyJWT · jsonschema
Web UI         Vue 3 · TypeScript · Vite 5 · Naive UI · Pinia · Vue Router · ECharts 5 · Tailwind CSS
Sandbox/Eval   Docker Dovecot 2.4.5 · pytest 9 · 32-email evaluation set
```

## 🚀 Quick Start

### Requirements

- Python 3.11+ (verified with 3.13.5)
- Node.js 20+ / npm (verified with 26.15.0 / 11.21.3)
- Optional: Docker (only for the local Dovecot sandbox via `sandbox-eval/docker-compose.yml`)

### One-command start

```bash
./scripts/start-dev.sh
```

The script will:

1. create `.venv` and install `client-agent`, `server-api` (editable);
2. on first run, `npm install && npm run build` to produce `web-ui/dist`;
3. on first run, create the demo database `server-api/data/phishguard.db` and seed the auditor / admin / two employees + default rule pack `v1.0.0`;
4. generate and persist a local JWT secret (`server-api/data/.jwt_secret`, mode 600);
5. start the server — open **http://127.0.0.1:8000** for the login page.

The first run prints four demo accounts and their passwords. Passwords can be overridden via env vars (only effective on first seed):

| Account | Role | Password env var |
| --- | --- | --- |
| `auditor` | Auditor (unique, global read-only) | `PG_AUDITOR_PASSWORD` |
| `admin` | Security admin | `PG_ADMIN_PASSWORD` |
| `alice` | Employee | `PG_EMPLOYEE_PASSWORD` |
| `bob` | Employee | `PG_EMPLOYEE2_PASSWORD` |

Other env vars: `PORT` (default `8000`), `PHISHGUARD_DB` (platform DB path), `PHISHGUARD_JWT_SECRET` (otherwise read from / written to the local secret file), `REBUILD_WEB=1` (force frontend rebuild).

> The default accounts and auto-generated secret are for local development and course demo only. Real deployments must use strong passwords and an explicit `PHISHGUARD_JWT_SECRET`.

<details>
<summary>Manual start (equivalent steps)</summary>

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e ./client-agent -e ./server-api

(cd web-ui && npm install && npm run build)

phishguard-admin --db server-api/data/phishguard.db seed \
  --auditor-password '<auditor-pw>' --admin-password '<admin-pw>' \
  --employee-password '<employee-pw>' --employee2-password '<employee2-pw>'

export PHISHGUARD_DB="$PWD/server-api/data/phishguard.db"
export PHISHGUARD_JWT_SECRET="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
uvicorn app.main:app --app-dir server-api --host 127.0.0.1 --port 8000
```

</details>

For standalone frontend development: `cd web-ui && npm run dev` — Vite proxies `/api` to `http://127.0.0.1:8000`.

## 🗂️ Project Structure

```
PhishGuard/
├── client-agent/              # Local Client Agent (Python 3.13 · phishguard CLI)
│   ├── phishguard/
│   │   ├── cli.py             # scan / import / lookup / sync-rules / deliver / daily
│   │   ├── imap_client.py     # read-only IMAP (EXAMINE + BODY.PEEK[] · IDLE · 163 ID · UID MOVE)
│   │   ├── parser.py          # static parsing (MIME / HTML / attachment magic / ZIP central directory)
│   │   ├── rules_engine.py    # 5-dimension, 21-rule white-box engine
│   │   ├── egress.py          # Egress Guard three-layer check
│   │   ├── pipeline.py        # scan pipeline · 4+2 queue
│   │   ├── store.py           # local SQLite (WAL, 8 tables)
│   │   ├── domains.py         # IDNA / TR39 homoglyph folding
│   │   └── timeout.py         # 10s subprocess hard timeout
│   └── tests/                 # 123 pytest cases
├── server-api/                # Server API (FastAPI + SQLite WAL)
│   ├── app/{main,audit,security,db,rules_utils,seed,cli}.py
│   └── tests/                 # 22 pytest cases
├── web-ui/                    # Vue 3 + TypeScript + Vite console
├── shared/                    # frozen contracts (schemas · rules.json · openapi.yaml · ddl · docs · validate scripts)
├── sandbox-eval/              # 32-email evaluation set · Dovecot sandbox · end-to-end evaluation
├── Makefile                   # make help / validate / test / eval / run
├── .github/workflows/ci.yml   # CI: contracts + pytest + evaluation + web build
├── scripts/                   # start-dev.sh · render_whiteboard.py
└── docs/                      # D1–D4 docs · assets (architecture diagrams, screenshots)
```

## 📈 Evaluation

```bash
# 1) contract validation
.venv/bin/python shared/tests/validate.py
.venv/bin/python shared/tests/validate_ddl.py
.venv/bin/python shared/tests/validate_openapi.py
.venv/bin/python sandbox-eval/generate_dataset.py --check

# 2) automated tests
(cd client-agent && ../.venv/bin/python -m pytest -q)   # 123 passed
(cd server-api && ../.venv/bin/python -m pytest -q)     # 22 passed

# 3) 32-email end-to-end evaluation
.venv/bin/python sandbox-eval/run_evaluation.py --out sandbox-eval/evaluation-report.json
```

Or use the Makefile: `make validate` · `make test` · `make eval` · `make run` · `make help` for all targets.

Results (rule pack `v1.0.0`, 32 emails = 20 malicious + 10 normal + 2 malformed):

| Metric | Result |
| --- | --- |
| Confusion matrix | TP=20, FN=0, FP=0, TN=10 |
| Detection rate | 20/20 = 100% |
| False-positive rate | 0/10 = 0% |
| Crashes / timeouts | 0 |
| Per-mail latency | mean 13.5 ms, P50 1.1 ms, P95 8.4 ms, max 382.9 ms (26 MB oversized sample) |
| Acceptance | detect ≥16/20 ✓ · FP ≤1/10 ✓ · crashes = 0 ✓ · rule coverage 21/21 ✓ |

See [`docs/D4-测试报告.md`](docs/D4-测试报告.md) for the full test report and [`docs/D4-演示脚本.md`](docs/D4-演示脚本.md) for the demo script.

## 🔐 Security & Data Boundaries

- Egress Guard runs three Fail-Closed layers before anything leaves the endpoint: L1 `alert.schema.json`, L2 `evidence_template` matching, L3 sensitive-content blacklist (plaintext mail, long Chinese text, Base64 runs, sensitive query params); all 6 dirty-data classes `DG-01~06` are blocked locally;
- every mail is scanned in an isolated subprocess with a 10-second hard timeout; the parser executes no code, fetches no links, extracts nothing to disk; ZIP is read from the central directory only; attachment types come from magic bytes;
- the platform DB, logs and audit records hold desensitised indicators and evidence only — operators cannot reconstruct the original mail;
- the local SQLite file is mode 0600; only SHA-256 of Agent Tokens is stored, plaintext is shown once at issuance.

## ⚠️ Known Limitations

- **Real mailbox online verification**: **163 verified live** — a real 163 account authenticated to `imap.163.com:993` (SSL + RFC 2971 `ID`), fetched via read-only `EXAMINE` + `BODY.PEEK[]` and scanned locally with `scan_bytes` (the `phishguard imap` subcommand); QQ credentials are not configured, still covered by the local Dovecot sandbox (9/9 smoke) and a 993/TLS handshake probe;
- **Evaluation path**: the 32 emails run through the client's offline `scan_bytes` pipeline, not fetched via IMAP after Dovecot delivery (the online path is covered separately by the sandbox smoke test);
- **Frontend bundle (addressed)**: route-level code splitting + on-demand ECharts (`echarts` / `zrender` split chunks) — main chunk 344.75 kB (gzip 111.07 kB), no >500 kB warning from `vite build`;
- **Dependency note**: one Starlette deprecation warning about `httpx` in server tests, harmless;
- **Rule weight calibration**: `v1.0.0` meets all expectations on the 32-email set; re-check rule efficacy when expanding the evaluation set.

## 🤝 Contributing

Issues and PRs are welcome. Before submitting:

1. `shared/` is the single source of truth — after changing it, run `shared/tests/validate*.py` and `generate_dataset.py --check`;
2. regression — 145 pytest cases pass, `run_evaluation.py` still gives TP=20 / FP=0;
3. smoke — `./scripts/start-dev.sh` starts and `http://127.0.0.1:8000` accepts login.

See [CONTRIBUTING.md](./CONTRIBUTING.md) and [SECURITY.md](./SECURITY.md) for details.

## 📚 Documentation

| Doc | Content |
| --- | --- |
| [D1 小组立项方案](docs/D1-小组立项方案.md) | Project charter, goals and plan |
| [D2 需求规格说明书](docs/D2-需求规格说明书.md) | Requirements, decision rules and acceptance criteria |
| [D3 详细设计说明书](docs/D3-详细设计说明书.md) | Detailed design, API contract and core algorithms |
| [D4 测试报告](docs/D4-测试报告.md) | Test record, requirement coverage and known limitations |
| [D4 演示脚本](docs/D4-演示脚本.md) | Demo script and talking points |
| [shared/api-contract.md](shared/api-contract.md) | API contract and error codes |
| [shared/rbac.md](shared/rbac.md) · [state-machine.md](shared/state-machine.md) · [dirty-data.md](shared/dirty-data.md) | RBAC matrix · state machine · dirty-data gate |
| [sandbox-eval/connectivity-report.md](sandbox-eval/connectivity-report.md) | Dovecot sandbox 9/9 smoke report |

## 💐 Contributors

Thanks to the friends (human + AI) who helped build PhishGuard:

<div align="center">
<table>
  <tr>
    <td align="center"><img src="./docs/assets/contributors/deepseek.png" width="64" alt="DeepSeek" /><br /><sub><b>DeepSeek</b></sub></td>
    <td align="center"><img src="./docs/assets/contributors/gemini.png" width="64" alt="Gemini" /><br /><sub><b>Gemini</b></sub></td>
    <td align="center"><img src="./docs/assets/contributors/cindy.png" width="64" alt="Cindy" /><br /><sub><b>Cindy</b></sub></td>
    <td align="center"><img src="./docs/assets/contributors/alma.png" width="64" alt="Alma" /><br /><sub><b>Alma</b></sub></td>
  </tr>
</table>
</div>

## 📄 License

[MIT](LICENSE) © 2026 zpatwt
