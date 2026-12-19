# AutoAudit.AI — Project Progress

_Last updated: 2026-12-19._ This file records what is built, what has been verified (with evidence), what is still pending, and the bugs found and fixed. Everything below is limited to what was actually run. Nothing here is projected or assumed.

> AutoAudit.AI is a **compliance-assistance** tool. It does not certify SOC 2, HIPAA or ISO 27001 compliance.

---

## 1. Status at a glance

| Area | Status |
|---|---|
| Backend API (FastAPI, auth, RBAC, tenancy, repos, audits, findings, reports, GitHub OAuth, org/audit-log) | ✅ Implemented and tested |
| Audit engine (concurrent DAG pipeline, 12 stages, retries, timeouts, cancellation) | ✅ Implemented and tested |
| Scanners: custom rules, Python AST, Semgrep 1.101.0, Bandit 1.8.0, Gitleaks 8.21.2, OSV dependency advisories, IaC (Docker/Compose/K8s/Terraform), CI config | ✅ Implemented and tested |
| Redaction (secrets + PII, before indexing/LLM/report/logs) | ✅ Implemented and tested |
| Indexing (Python AST, tree-sitter JS/TS, chunking, pgvector, incremental reuse) | ✅ Implemented and tested |
| RAG + Gemini structured output + citation verification | ✅ Implemented. ⚠️ Tested only with a fake LLM client (no `GEMINI_API_KEY` available) |
| Deterministic fallback (no API key) | ✅ Default mode and verified |
| Framework catalogues: SOC 2 (61), HIPAA (46), ISO 27001 (93) controls (paraphrased, attributed) | ✅ |
| Reports: JSON / HTML / PDF / Markdown, remediation plan, comparison | ✅ (PDF content verified as `%PDF`; visual review of the PDF layout still pending) |
| Celery + Redis job queue (idempotent, locked, acks_late) | ✅ Tested |
| CLI (`python -m app.cli scan`) with fail-on/warn-on policy | ✅ Tested locally |
| Frontend (React + TS + Tailwind + Radix + Recharts, light/dark) | ✅ Built, typechecked, unit-tested; UI E2E (Playwright) **passes end-to-end** |
| Docker images + docker-compose (db, redis, api, worker, web/nginx) | ✅ Full stack runs locally |
| GitHub Actions (composite action, reusable workflow, example, repo CI) | ✅ Written, linted (actionlint 1.7.12), and the action's scan step run locally. ⚠️ Not yet run on GitHub |
| Docs (README, ARCHITECTURE, SECURITY, REDACTION, SEVERITY, FRAMEWORKS, DEPLOYMENT) | ⏳ Pending |
| Demo mode seed script | ⏳ Pending (`DEMO_MODE` setting and `is_demo` flag exist) |
| Screenshots | ✅ 14 screenshots in `docs/screenshots/` (captured by the UI E2E run against the real stack) |

---

## 2. Verification evidence

All runs were on Windows 11 + Docker Desktop. Backend tests ran inside the `autoaudit-backend` image against PostgreSQL 16 + pgvector and Redis 7.4 from docker-compose.

| Suite | Command (abridged) | Result |
|---|---|---|
| Backend unit + security + e2e | `pytest tests/unit tests/security tests/e2e` | **105 passed** (26.7 s) |
| Backend integration (real Postgres/pgvector/Redis) | `pytest tests/integration` | **32 passed** (26.1 s) |
| Frontend typecheck | `tsc -b` | clean |
| Frontend unit tests | `vitest run` | **13 passed** |
| Frontend production build | `vite build` | OK |
| UI E2E (Playwright/Chromium in `mcr.microsoft.com/playwright:v1.49.1-noble`, against the compose stack via nginx) | `frontend/e2e/ui-e2e.mjs` | Passed: login redirect, register (weak password rejected), empty states, ZIP upload, start audit, live progress → completed, findings filters, finding detail shows `[REDACTED:…]` with no raw key, triage (justification enforced), controls, report + PDF download, compare empty state, dashboard, frameworks, settings, dark theme. Sign-out also passes: it reaches `/login` and `/api/auth/me` then returns 401. **Result: `UI E2E PASSED`.** |
| Docker images | `docker compose build api web` | both built |
| Full-stack API smoke via nginx (`scripts/api_smoke.sh http://127.0.0.1:8080`) | upload sample ZIP → Celery audit → poll → findings → exports | status `completed` 100%; **67 findings** (5 critical, 37 high on dashboard); PDF 66,896 B, JSON 550,298 B, HTML 143,509 B |
| actionlint (incl. shellcheck) on `.github/workflows/*` | `docker run rhysd/actionlint` | exit 0 |
| Composite action scan step, run locally under Git Bash with simulated `GITHUB_*` env against a copy of the sample repo | script extracted from `action.yml` | `fail-on: none` → outcome `warn`, exit 0, `::warning`; `fail-on: critical` → outcome `fail`, exit 1, `::error`. Outputs: 64 findings, 4 critical, 35 high, 12 medium (OSV off). Job summary written. No planted dummy secret in any report file. Invalid threshold, framework, `../` path and absolute out-dir are all rejected (exit 2) |
| CI backend test invocation (`--user 0 -p no:cacheprovider`) | `pytest tests/unit tests/security` | **91 passed** |
| CLI scan of sample repo (earlier build) | `python -m app.cli scan sample_repositories/vulnerable-clinic-app` | `completed`; all scanners `completed`; README prompt-injection flagged |

The integration tests cover:
- Register, login and me; weak passwords rejected; validation errors don't echo input; lockout after 10 failures (HTTP 423); unauthenticated requests get 401; a forged `alg=none` JWT is rejected; cookie auth without the CSRF header gets 403.
- The full audit lifecycle with an idempotency key; findings filters (severity, framework, search); finding detail; triage with a required justification and history; report, PDF, JSON and HTML exports (the HTML has a CSP).
- **No sample secret appears in any API response, `indexed_chunks.content_redacted` row, or finding snippet or description.**
- pgvector embedding reuse on a re-audit (0 new chunks), and comparison between two audits.
- **Cross-tenant access returns 404** on every resource; viewers can't upload.
- Malicious uploads are rejected: path traversal, ZIP bomb, non-ZIP files and wrong extensions. SSRF attempts are rejected: http, metadata IP, localhost, a non-allowlisted host, `file://`, and credentials in the URL.
- Security headers; audit-log entries; cancellation.
- Celery duplicate-delivery lock; already-finished audits aren't rerun.

---

## 3. Bugs found and fixed (from test runs)

1. Semgrep image build failed (no `pkg_resources`). Fix: install `setuptools<75` in the semgrep venv.
2. `gitleaks --report-path -` produced nothing. Fix: report to `/dev/stdout`, so secrets never touch disk.
3. Docker path mangling under Git Bash. Fix: `MSYS_NO_PATHCONV=1`.
4. OSV advisories for the same package were merged by dedup. Fix: one aggregated finding per package (`advisory_group`).
5. Bandit and AST findings on the same line weren't merged. Fix: dedup now uses overlapping family tags.
6. Fingerprints changed after snippet fill. Fix: `line_key` (a keyed hash of the flagged line content).
7. Celery enqueue failed with a kombu/redis version mismatch. Fix: pin `kombu==5.4.2`.
8. The findings endpoint returned 500 (ORM object passed to Pydantic). Fix: build an explicit dict.
9. `app.config["SECRET_KEY"] = "..."` leaked into snippets and prompts. Fix: secret-assignment regex.
10. Email PII overlapping URL credentials broke redaction. Fix: secret spans take precedence over PII.
11. Luhn uniformity check rejected the 4111… test card. Fix: threshold `<= 1`.
12. Dedup merged two different rules from the same scanner (DKR-001 and DKR-002). Fix: same-source/different-rule guard.
13. vitest 2 bundled vite 5, causing a type conflict. Fix: vitest 3.0.5.
14. Sign-out left a stale signed-in user in the UI, because `queryClient.clear()` detached the mounted `me` observer. Fix: set `me` to null in place and remove the other cached queries. Found by the UI E2E test.
15. `action.yml` failed to parse: an unquoted `description: Policy outcome: …` (the colon ends the plain scalar). Fix: quote it. Found by a YAML parse check.
16. When the action's report-summary parse failed, the step exited 0 with empty outputs. Fix: that failure is now fatal (exit 3, `::error`). Found by the local run.
17. In the reusable workflow, scanning `.` would also have scanned the action checkout, including the vulnerable sample repo. Fix: the scanned code goes into `scan-target/` and the action into `.autoaudit-action/`.

---

## 4. Known limitations (honest)

- **The Gemini path has never been exercised against the real API.** It was tested only with a fake client, because no key was available. Model names (`gemini-2.5-flash`, `gemini-embedding-001`) are configurable through env.
- **GitHub OAuth was not tested end-to-end against github.com.** No OAuth app was configured. The state signing and the routes are implemented.
- The GitHub Actions workflows haven't run on GitHub yet. Not exercised: `docker/build-push-action` GHA caching, `actions/upload-artifact` inside the composite action, the `gh pr comment --edit-last --create-if-none` PR comment, and the cross-repo checkout in the reusable workflow (it defaults to `dekuotaku123/autoaudit-ai@main`). Building the image inside the action without `image:` takes several minutes; no prebuilt image is published to GHCR yet.
- Static analysis has false positives and negatives. Organizational controls (policies, training, vendor management) can't be assessed from code and are marked "requires human verification".
- Evidence coverage % is **not** a compliance percentage.
- No hosted deployment has been done. Hosting-provider limits still need to be researched for `DEPLOYMENT.md`.

---

## 5. Pending tasks (next session)

1. Push and confirm that `ci.yml` passes on GitHub. Optionally publish the backend image to GHCR so callers can set `image:`.
2. Docs: README plus `docs/ARCHITECTURE.md`, `SECURITY.md`, `REDACTION.md`, `SEVERITY.md`, `FRAMEWORKS.md`, `DEPLOYMENT.md`.
3. Demo-mode seed script (demo user, sample repo, real audit, labeled demo).
4. Visual check of the rendered PDF report.
5. Lock Python dependencies (`pip freeze` → `requirements.lock`).
6. Final engineering summary.

---

## 6. How to run (current state)

```bash
cp .env.example .env            # set SECRET_KEY (>=32 chars); GEMINI_API_KEY optional
docker compose up -d --build    # db, redis, api, worker, web
# open http://localhost:8080   (API docs: http://localhost:8080/api/docs if enabled)

# backend tests (needs the compose db/redis running)
MSYS_NO_PATHCONV=1 docker run --rm --network autoaudit_default \
  -v "$PWD/backend:/app" -v "$PWD/compliance_controls:/app/compliance_controls:ro" \
  -v "$PWD/sample_repositories:/samples:ro" -w /app \
  -e SAMPLE_REPO=/samples/vulnerable-clinic-app -e AUTOAUDIT_CONTROLS_DIR=/app/compliance_controls \
  -e REDIS_URL=redis://redis:6379/1 autoaudit-backend:latest \
  python -m pytest tests -q

# frontend
cd frontend && npm ci && npx tsc -b && npx vitest run && npm run build
```

## 7. Repository layout

```
backend/              FastAPI app, engine, scanners, redaction, indexing, RAG, reporting, workers, alembic, tests
compliance_controls/  soc2.yaml, hipaa.yaml, iso27001.yaml (paraphrased control catalogues)
frontend/             React + TypeScript SPA, nginx config, Dockerfile, unit tests, e2e/ui-e2e.mjs
sample_repositories/  vulnerable-clinic-app (intentionally vulnerable; DUMMY credentials only)
scripts/              dev-cli.sh, api_smoke.sh, make_sample_zip.py
docs/screenshots/     UI screenshots (generated by the UI E2E script)
github-actions/       composite action (action.yml, README with token scopes, examples/)
.github/workflows/    ci.yml (backend+frontend+action smoke), autoaudit-reusable.yml
docker-compose*.yml   local / single-host deployment
```
