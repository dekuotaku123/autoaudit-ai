# AutoAudit.AI — Project Progress

_Last updated: 2026-12-19 (session 2)._ This file records what is built, what has been verified (with evidence), what is still pending, and the bugs found and fixed. Everything below is limited to what was actually run. Nothing here is projected or assumed.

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
| RAG + Gemini structured output + citation verification | ✅ Verified against the real Gemini API (`gemini-3.5-flash-lite`, `gemini-embedding-2`): sample audit, 25 controls, 45 LLM findings all citation-verified, 0 rejected, 1 retried 429 |
| GitHub OAuth (connect, list repos, private clone) | ✅ Verified against github.com: OAuth connect, repo listing, branch listing and a private-repo clone; token not written to `.git` |
| Deterministic fallback (no API key) | ✅ Default mode and verified |
| Framework catalogues: SOC 2 (61), HIPAA (46), ISO 27001 (93) controls (paraphrased, attributed) | ✅ |
| Reports: JSON / HTML / PDF / Markdown, remediation plan, comparison | ✅ (PDF layout reviewed page by page; two layout bugs fixed, see §3) |
| Celery + Redis job queue (idempotent, locked, acks_late) | ✅ Tested |
| CLI (`python -m app.cli scan`) with fail-on/warn-on policy | ✅ Tested locally |
| Frontend (React + TS + Tailwind + Radix + Recharts; neon-on-ink design, dark default, light toggle) | ✅ Built, typechecked, unit-tested; UI E2E (Playwright) **passes end-to-end** |
| Docker images + docker-compose (db, redis, api, worker, web/nginx) | ✅ Full stack runs locally |
| GitHub Actions (composite action, reusable workflow, example, repo CI) | ✅ Written, linted (actionlint 1.7.12), and the action's scan step run locally. ⚠️ Not yet run on GitHub |
| Docs (README, ARCHITECTURE, SECURITY, REDACTION, SEVERITY, FRAMEWORKS, DEPLOYMENT) | ✅ Written from the code; claims checked against code, config and tests |
| Demo mode seed script (`app.scripts.seed_demo`) | ✅ Demo user + demo-labelled sample repo + one real audit; idempotent; auto-runs in the background when `DEMO_MODE=true`; integration-tested |
| Demo video (`scripts/record_demo.mjs`) | ✅ 3-minute narrated Playwright recording of the real app, with GitHub OAuth and Gemini analysis (hosted on Google Drive, linked from the README) |
| Python dependency lock (`backend/requirements.lock`) | ✅ Used as a pip constraints file by `backend/Dockerfile` |
| Screenshots | ✅ 15 screenshots in `docs/screenshots/` (captured by the UI E2E run against the real stack) |

---

## 2. Verification evidence

All runs were on Windows 11 + Docker Desktop. Backend tests ran inside the `autoaudit-backend` image against PostgreSQL 16 + pgvector and Redis 7.4 from docker-compose.

| Suite | Command (abridged) | Result |
|---|---|---|
| Backend, full suite (unit + security + e2e + integration), latest run | `pytest tests` | **142 passed** (63 s) |
| Backend unit + security + e2e (earlier run) | `pytest tests/unit tests/security tests/e2e` | **105 passed** (26.7 s) |
| Backend integration (real Postgres/pgvector/Redis) | `pytest tests/integration` | **32 passed** (26.1 s) |
| Frontend typecheck | `tsc -b` | clean |
| Frontend unit tests | `vitest run` | **13 passed** |
| Frontend production build | `vite build` | OK |
| UI E2E (Playwright/Chromium in `mcr.microsoft.com/playwright:v1.49.1-noble`, against the compose stack via nginx) | `frontend/e2e/ui-e2e.mjs` | Passed: login redirect, register (weak password rejected), empty states, ZIP upload, start audit, live progress → completed, findings filters, finding detail shows `[REDACTED:…]` with no raw key, triage (justification enforced), controls, report + PDF download, compare empty state, dashboard, frameworks, settings, dark default with light toggle. Public homepage at `/` (neon-on-ink design; every figure on it comes from the control catalogues or a real sample scan). The hero URL box pre-fills the add-repository dialog. Sign-out returns to the homepage and `/api/auth/me` then returns 401. Signing in from `/login` lands on the homepage, which links to `/dashboard`. **Result: `UI E2E PASSED`.** |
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
18. There was no public homepage (`/` was the dashboard behind login), so login always landed in the workspace. Fix: a public homepage at `/`, the dashboard moved to `/dashboard`, login lands on home, and the logo links home.
19. After sign-out, signing back in returned you to the page you signed out from. The route guard redirected to `/login` and remembered that page before the sign-out handler could navigate (its component had already unmounted). Fix: navigate to `/` first, then clear the session. Found by the UI E2E test.
20. Bundled fonts (Inter, JetBrains Mono) were partly inlined by Vite as `data:` URIs, which the CSP (`default-src 'self'`) blocks in production. Fix: `assetsInlineLimit: 0`. Found by the UI E2E console-error check.
21. A flaky E2E step: the severity filter count used a fixed 800 ms wait. Fix: poll until the filtered rows appear. `page.waitForFunction` can't be used, because the CSP forbids eval.
22. PDF control tables: the status text ("potentially non compliant") overflowed into the Rationale column. Fix: wrap it in a Paragraph. Found by the PDF visual review.
23. PDF headings could be stranded at the bottom of a page. Fix: `keepWithNext` on h2/h3.
24. The severity donut chart was captured half-drawn (Recharts grow-in animation). Fix: `isAnimationActive={false}`.
25. Eight control titles were cut at the first comma (unquoted values inside YAML flow mappings, e.g. SOC 2 CC8.1 showed "Authorised"). Fix: quoted; all catalogues reload with no stray keys.
26. The GitHub OAuth token could be sent to a non-GitHub host (a `source: github` repository with a gitlab.com/bitbucket.org URL). Fix: rejected at connect time, and the worker re-checks the host before attaching the token. Integration test added.
27. "Per-user" rate limits (upload, audit create, connect) ran before authentication and fell back to the client IP. Fix: the user limiter depends on the principal.
28. Behind nginx every request appeared to come from nginx's IP, so per-IP limits were shared by all users. Fix: nginx resolves the real client IP (`real_ip` from private hops only) and uvicorn trusts forwarded headers from nginx; nginx keeps an outer proxy's `X-Forwarded-Proto`.
29. A timed-out pipeline stage still blocked the audit until its thread finished (the executor's `with` block joined it). Fix: shut the pool down with `wait=False`; progress now advances on timeout. Unit test added.
30. Exception tracebacks in logs bypassed the secret scrubber. Fix: `JsonFormatter` scrubs them. Test added.
31. Embedding requests skipped the outbound secret check that LLM prompts get. Fix: each input is checked and scrubbed. Test added.
32. Five `.env` settings (`GIT_ALLOWED_HOSTS`, `MAX_UPLOAD_MB`, `LLM_*`) were never passed into the containers. Fix: added to `docker-compose.yml`.
33. Demo seeding ran before uvicorn, so a slow or failing seed could fail the healthcheck and stop the stack. Fix: it runs in the background and a failure is only logged; the healthcheck has a 60 s start period.
34. The default Gemini model (`gemini-2.5-flash`) had been retired (404), so every LLM call would have failed. Fix: default `gemini-3.5-flash-lite` (about 2 s per call; `gemini-3.8-flash` took about 115 s and timed out once) and `gemini-embedding-2`. Found on the first real-API run.
35. Application logs from audits were lost in the Celery worker (its stdout proxy swallowed the JSON handler's output). Fix: log to the real stdout and disable Celery's stdout redirection.
36. The LLM can report one issue under several controls, which produced duplicate findings. Fix: merge by title and cited location, mapped to all those controls. Unit test added.
37. The uvicorn access log recorded the OAuth `code` and `state` from the callback URL. Fix: masked by a log filter. Test added.

---

## 4. Known limitations (honest)

- The GitHub Actions workflows haven't run on GitHub yet. Not exercised: `docker/build-push-action` GHA caching, `actions/upload-artifact` inside the composite action, the `gh pr comment --edit-last --create-if-none` PR comment, and the cross-repo checkout in the reusable workflow (it defaults to `dekuotaku123/autoaudit-ai@main`). Building the image inside the action without `image:` takes several minutes; no prebuilt image is published to GHCR yet.
- **Gemini free tier:** calls are spaced at 30/min, 2 concurrent; an occasional 429 is retried. A full sample audit spends about 2 minutes in the LLM stage (25 controls). The LLM's judgement is not deterministic between runs.
- **GitHub OAuth tokens must not expire:** the backend stores only the access token and has no refresh-token handling, so the OAuth App must have "Expire user access tokens" turned off.
- Static analysis has false positives and negatives. Organizational controls (policies, training, vendor management) can't be assessed from code and are marked "requires human verification".
- Evidence coverage % is **not** a compliance percentage.
- **Adding an existing user to an organization does not work.** Registration always creates a personal organization, and `POST /api/org/members` rejects users who already have one (409). A consent-based invite flow is needed; it is not built.
- `seed_controls` upserts but never deletes controls removed from the YAML. Rotating `SECRET_KEY` changes redaction ids and finding fingerprints and makes stored GitHub tokens unreadable.
- No hosted deployment has been done. Hosting-provider limits still need to be researched for `DEPLOYMENT.md`.

---

## 5. Pending tasks (next session)

1. Push, and confirm that `ci.yml` passes on GitHub. Optionally publish the backend image to GHCR so callers can set `image:`.
2. ~~Upload the demo video and link it in the README~~ (done: Google Drive).
3. Organization invites (see Known limitations).
4. Refresh-token support for GitHub OAuth Apps with expiring tokens.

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
scripts/              dev-cli.sh, api_smoke.sh, make_sample_zip.py, record_demo.mjs
docs/                 ARCHITECTURE, SECURITY, REDACTION, SEVERITY, FRAMEWORKS, DEPLOYMENT
docs/screenshots/     UI screenshots (generated by the UI E2E script)
github-actions/       composite action (action.yml, README with token scopes, examples/)
.github/workflows/    ci.yml (backend+frontend+action smoke), autoaudit-reusable.yml
docker-compose*.yml   local / single-host deployment
```
