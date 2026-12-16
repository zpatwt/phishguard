# Security Policy

PhishGuard is a security tool — we take reports about it seriously.

## Reporting a vulnerability

**Please do not open a public GitHub Issue for security problems.**

- Use GitHub's private **Security → Report a vulnerability** (Security Advisory) on this repository; or
- If that is not available, contact the maintainers privately and include only enough detail to reproduce.

Please include: affected component (`client-agent` / `server-api` / `web-ui` / `shared`), reproduction steps, impact, and an optional suggested fix. We aim to acknowledge within a few days.

## Scope — what we care about most

These are the invariants the design promises; a bypass is a security bug:

1. **原文不离端 (original email never leaves the endpoint)** — any path that lets mail body, subject, plaintext addresses, raw attachments or original filenames reach the platform, a log, or disk outside the protected store;
2. **Egress Guard bypass** — any payload that passes L1 Schema / L2 evidence template / L3 sensitive-content checks while carrying sensitive data (the `DG-01~06` cases are the baseline);
3. **Auth / authz** — JWT or Agent Token bypass, privilege escalation (employee → admin / auditor), cross-user alert visibility, audit-role leaks;
4. **Integrity of the audit hash chain** — making tampering, a missing row or truncation go undetected, or producing a valid anchor mismatch;
5. **Rule / contract integrity** — publishing a rule package without validation, or an unvalidated rollback;
6. **Classic web issues** — XSS, SQL injection, SSRF, path traversal, etc.

## By design (not vulnerabilities)

- The **demo accounts and default passwords** printed by `scripts/start-dev.sh` are for local development and course demos only. Real deployments must override them via `PG_*_PASSWORD` / `PHISHGUARD_JWT_SECRET`.
- Plain **HTTP on `127.0.0.1`** is allowed for local demo; production requires HTTPS.
- The **local SQLite file is mode 0600** and the JWT secret is stored in `server-api/data/.jwt_secret` (mode 600) by design.
- The **evaluation dataset** (`sandbox-eval/dataset/*.eml`) is generated test data and intentionally contains simulated phishing content.

## Supported versions

Fixes land on the `main` branch. Only the latest `main` is supported.
