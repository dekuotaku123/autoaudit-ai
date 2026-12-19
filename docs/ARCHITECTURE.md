# AutoAudit.AI architecture

AutoAudit.AI scans one repository snapshot with deterministic scanners, optionally asks an LLM to review retrieved code
for each compliance control, and produces a report that maps findings to SOC 2, HIPAA and ISO/IEC 27001 controls.
It is a compliance-assistance tool. It does not certify compliance.

## Components

| Component | Code | Runs as | Role |
|---|---|---|---|
| Web UI | `frontend/` (React, TypeScript, Tailwind, built by Vite) | `web` container: unprivileged nginx on port 8080 | Serves the SPA and proxies `/api/` to the API |
| API | `backend/app/main.py`, `backend/app/api/` (FastAPI) | `api` container: uvicorn on port 8000 | Auth, repositories, audits, findings, reports; enqueues audit jobs |
| Worker | `backend/app/workers/` (Celery) | `worker` container, queue `audits` | Runs the audit pipeline |
| Audit engine | `backend/app/engine/pipeline.py` | Inside worker, CLI, or the demo seeder | 12-stage DAG; persistence-agnostic |
| Database | PostgreSQL 16 + pgvector (`pgvector/pgvector:pg16`) | `db` container, volume `pgdata` | All relational data and code-chunk embeddings |
| Queue / cache | Redis 7.4 | `redis` container, no persistence | Celery broker and result backend, per-audit locks, rate limits, LLM response cache |
| CLI | `backend/app/cli.py` | `python -m app.cli scan PATH` | Same engine, in-memory vector store, writes files; used by the GitHub Action |
| GitHub Action | `github-actions/autoaudit/action.yml`, `.github/workflows/` | CI runner (`docker run ... python -m app.cli scan`) | Scans a checked-out repository and uploads the report as an artifact |

The API, worker and CLI share one image (`backend/Dockerfile`). It includes Semgrep (in its own virtualenv),
Bandit, Gitleaks (checksum-verified release binary) and git, and runs as an unprivileged user (uid 10001).

## Deployment topology

```mermaid
flowchart LR
    browser[Browser] -->|HTTP :8080 or HTTPS via your reverse proxy| web
    subgraph compose[docker compose project: autoaudit]
        web["web<br/>nginx: SPA + /api/ proxy"] -->|/api/ -> http://api:8000| api["api<br/>FastAPI / uvicorn"]
        api --> db[("db<br/>PostgreSQL 16 + pgvector<br/>volume: pgdata")]
        api --> redis[("redis<br/>broker, locks,<br/>rate limits, LLM cache")]
        worker["worker<br/>Celery, queue 'audits'"] --> redis
        worker --> db
        api --- ws[("volume: workspaces<br/>/data/uploads, /data/workspaces")]
        worker --- ws
    end
    worker -. optional .-> gemini[Gemini API]
    worker -. optional .-> osv[OSV.dev API]
    worker -. git clone .-> githosts[Allowed git hosts]
```

Only `web` publishes a port to the host (`${WEB_BIND:-127.0.0.1}:${WEB_PORT:-8080}`). `db` publishes
`127.0.0.1:5433` for local development convenience. See [DEPLOYMENT.md](DEPLOYMENT.md).

## Request and audit flow

### 1. Repository intake

| Source | Endpoint | What happens |
|---|---|---|
| ZIP upload | `POST /api/repositories/upload`, `POST /api/repositories/{id}/snapshots` | Archive is size-checked while streaming (`MAX_UPLOAD_MB`), stored under `/data/uploads`, and a `repository_snapshots` row records `upload_path` and `upload_sha256` |
| Git URL / GitHub | `POST /api/repositories/connect` | Only a `repositories` row is created. The clone happens later, in the ingestion stage, restricted to `GIT_ALLOWED_HOSTS`. For GitHub sources the user's OAuth token (if connected) is used |

### 2. Audit creation (`POST /api/audits`, `backend/app/api/routes/audits.py`)

1. Requires role `member` or higher. Rate-limited per user per hour (`rate_limit_upload_per_hour`).
2. If an `Idempotency-Key` header is sent and an audit with that key already exists in the org, it is returned instead of creating a new one.
3. At most 3 audits per organization may be `queued` or `running` at once (HTTP 429 otherwise).
4. For ZIP repositories the latest (or requested) uploaded snapshot is attached.
5. An `audits` row (`status=queued`) and one `audit_stages` row per pipeline stage (`status=pending`) are inserted, and an `audit.create` event is written to `audit_logs`.
6. The Celery task `app.workers.tasks.run_audit` is enqueued with task id `audit-<uuid>`. If the broker is unreachable the audit is marked `failed` and the API returns 503. (With `APP_ENV=test` the audit runs in a background thread instead.)

### 3. Celery task: locking and idempotency (`backend/app/workers/`)

| Mechanism | Setting | Effect |
|---|---|---|
| Late ack | `task_acks_late=True`, `task_reject_on_worker_lost=True` | A task whose worker dies is redelivered |
| Prefetch | `worker_prefetch_multiplier=1` | Each worker process takes one audit at a time |
| Per-audit lock | Redis lock `audit-lock:<id>`, timeout 4 h | A duplicate delivery returns `"duplicate"` without running |
| Terminal check | `execute_audit` | An audit already `completed`, `completed_with_errors`, `failed` or `cancelled` is never re-run |
| Clean restart | `execute_audit` | On (re)start, previous findings, assessments, scanner results and reports for the audit are deleted and stages reset |
| Retries | `max_retries=2`, 30 s delay | Only for Redis connection errors |
| Time limits | soft 3 h, hard 3 h 5 min; broker visibility timeout 4 h | |

### 4. Pipeline (`backend/app/engine/pipeline.py`)

The 12 stages (`STAGE_NAMES`) form a DAG and run on a thread pool of `stage_concurrency` threads (default 4).

```mermaid
flowchart LR
    ingestion[ingestion] --> metadata[metadata]
    ingestion --> secret_scan[secret_scan]
    ingestion --> static_analysis[static_analysis]
    ingestion --> dependency_scan[dependency_scan]
    ingestion --> iac_scan[iac_scan]
    ingestion --> code_structure[code_structure]
    ingestion --> indexing[indexing]
    code_structure -.-> indexing
    secret_scan -.-> indexing
    metadata -.-> compliance_mapping[compliance_mapping]
    secret_scan -.-> compliance_mapping
    static_analysis -.-> compliance_mapping
    dependency_scan -.-> compliance_mapping
    iac_scan -.-> compliance_mapping
    ingestion --> compliance_mapping
    compliance_mapping --> rag_analysis[rag_analysis]
    indexing -.-> rag_analysis
    compliance_mapping --> validation[validation]
    rag_analysis -.-> validation
    validation --> report[report]
```

Solid arrows are hard dependencies (must complete, otherwise the stage is `skipped`). Dashed arrows are soft
dependencies (must only finish, success or failure). One failing scanner therefore does not abort the audit.

| Stage | What it does | Timeout | Retries* |
|---|---|---|---|
| `ingestion` | Extracts the ZIP safely (file count, size, compression-ratio limits) or clones the repo; builds the file inventory; stores snapshot and `repository_files`; loads controls | 900 s | 1 |
| `metadata` | Collects evidence items, repository-level checks, languages, web frameworks | 600 s | 1 |
| `secret_scan` | Built-in secret patterns plus Gitleaks; flags sensitive files; registers found secret values with the redactor | 600 s | 1 |
| `static_analysis` | Built-in line rules, Python AST checks, Bandit (when Python files exist), Semgrep | 900 s | 1 |
| `dependency_scan` | Parses manifests and lockfiles, flags unpinned dependencies; queries OSV.dev when `OSV_ENABLED` | 600 s | 1 |
| `iac_scan` | Dockerfile, compose, Kubernetes YAML, Terraform/HCL and IAM JSON checks | 600 s | 1 |
| `code_structure` | Symbols and imports: Python via stdlib AST, JS/TS via tree-sitter (regex fallback) | 600 s | 1 |
| `indexing` | Chunks files (line-anchored, redacted), embeds, stores in the vector store | 1200 s | 1 |
| `compliance_mapping` | De-duplicates all issues, maps them to controls, produces deterministic control assessments | 600 s | 0 |
| `rag_analysis` | Retrieval per control; optional LLM review (see below) | 1800 s | 0 |
| `validation` | Fills redacted snippets; folds LLM findings that duplicate a deterministic finding | 600 s | 0 |
| `report` | Builds the canonical report dict | 600 s | 1 |

\* Effective retries are `min(stage retries, settings.stage_retries)`; `stage_retries` defaults to 1. Retries back off
`min(10, 2^attempt)` seconds.

Final status:

| Status | Condition |
|---|---|
| `cancelled` | Cancellation was requested or any stage ended `cancelled` |
| `failed` | Any of `ingestion`, `compliance_mapping`, `validation`, `report` did not complete |
| `completed_with_errors` | Some non-critical stage failed or was skipped |
| `completed` | All stages completed |

**Timeouts.** A stage running longer than its timeout is marked `failed`, progress advances, and dependants proceed.
The thread itself cannot be killed; the pipeline does not wait for it (the pool is shut down with `wait=False`) and its
result is ignored. Scanner subprocesses have their own timeout (`scanner_timeout_s`, default 300 s).

**Cancellation.** `POST /api/audits/{id}/cancel` sets `cancel_requested`. A queued audit is marked `cancelled`
immediately and its Celery task revoked. For a running audit the worker polls the flag (at most every 2 s); no new
stages start, and long-running stages call `ctx.check_cancel()` between units of work.

**Progress.** Each stage has a weight; the worker's `DbReporter` writes stage status, attempts, duration, detail
and error to `audit_stages`, and the weighted percentage to `audits.progress`.

### 5. Persistence (`backend/app/services/audit_runner.py`)

After the pipeline returns, `_persist` writes, in one transaction:

- final `status`, `finished_at`, `error` (crash message or list of failed stages), `llm_mode_used`
- one `scanner_results` row per scanner run
- `findings` (with `finding_controls` links), `control_assessments`, and the full redacted report in `reports.content`
- a compact `audits.summary` (counts by severity, per-framework coverage, analysis mode) used by lists and the dashboard
- marks the snapshot and its indexed files as `indexed`

The extracted source under `/data/workspaces/<audit-id>` is deleted afterwards unless `retain_workspaces` is true.
Uploaded archives in `/data/uploads` are kept.

### 6. API to UI

The audit page polls `GET /api/audits/{id}/progress` every 2.5 s until the status is terminal, then reads findings,
controls, report and comparison endpoints. Reports are exported via `/api/audits/{id}/report/{json,pdf,html}`.
Interactive API docs are served at `/api/docs`.

## Data model (key tables)

Defined in `backend/app/models/__init__.py`; schema created by Alembic (`backend/alembic/versions/0001_initial_schema.py`).

| Table | Purpose |
|---|---|
| `organizations`, `users`, `memberships` | Tenancy. A membership links a user to an org with a role |
| `github_connections` | One per user; OAuth token stored Fernet-encrypted, never returned by the API |
| `repositories` | Per-org repository; `source_type` is `zip`, `git` or `github`; `is_demo` flag |
| `repository_snapshots` | One analysed state: commit SHA or tree hash, upload path, file counts, languages, `indexed` |
| `repository_files` | Inventory per snapshot: path, language, sha256, size, sensitive/excluded flags |
| `indexed_chunks` | Redacted code chunks with line ranges and a 768-dim `vector` embedding (HNSW cosine index) |
| `frameworks`, `compliance_controls` | Control catalogue, upserted from `compliance_controls/*.yaml` on API start |
| `audits` | One run: frameworks, status, progress, analysis mode, cancel flag, idempotency key, summary |
| `audit_stages` | One row per pipeline stage per audit |
| `scanner_results` | Status, version, issue count and duration per scanner |
| `findings`, `finding_controls` | Findings (deterministic or LLM) with redacted evidence, triage status, priority, and control links |
| `control_assessments` | Per-control status, rationale, `assessed_by`, LLM validation outcome, retrieved context |
| `reports` | Canonical report JSON (schema version `1.0`), one per audit |
| `finding_status_history` | Triage changes (who, when, old/new status, note) |
| `audit_logs` | Security trail of user actions (auth, uploads, audits, triage, exports) |

## Multi-tenancy and RBAC (`backend/app/api/deps.py`)

- **Authentication.** A JWT (signed with `SECRET_KEY`) is accepted from an `Authorization: Bearer` header or the
  httpOnly `aa_session` cookie (SameSite=Strict; `Secure` when `APP_ENV=production`).
- **CSRF.** Cookie-authenticated requests other than GET/HEAD/OPTIONS must carry `X-AutoAudit-CSRF: 1`. The SPA
  sends it on every request.
- **Tenant context.** `get_principal` resolves the user's first membership to an `org_id` and role. Org-scoped
  queries filter by `org_id` (for example `get_audit` returns 404 for audits in another org).
- **Roles.** `viewer < member < admin < owner`. `require_role("member")` guards state-changing actions such as
  creating or cancelling audits.
- **Rate limiting.** Fixed-window counters in Redis with an in-process fallback: a global per-IP API limit
  (`rate_limit_api_per_minute`, default 300), login/registration (`rate_limit_auth_per_minute`, default 10), and
  uploads/audit creation (`rate_limit_upload_per_hour`, default 30).

## Indexing (`backend/app/indexing/`)

| Module | Role |
|---|---|
| `chunker.py` | Splits files into line-anchored chunks (symbol-aware when structure is available, else windows of 60 lines with 8 overlap; max 120 lines / 6000 chars). Content is redacted. Flags chunks matching prompt-injection phrases |
| `structure.py` | Python AST and tree-sitter (JS/TS) symbol extraction, regex fallback |
| `embeddings.py` | `GeminiEmbedder` (when a key is configured and the LLM is enabled) or `HashingEmbedder`, a deterministic local lexical embedder needing no network |
| `vector_store.py` | `VectorStore` protocol and `InMemoryVectorStore` (CLI, tests) |
| `pg_store.py` | `PgVectorStore` (server): cosine search per snapshot and embedding model |

Incremental reuse: the server store reuses embeddings of files with the same sha256 and embedding model from an
earlier snapshot of the same repository. If the embedding provider fails mid-run, the whole snapshot falls back to
the hashing embedder. Vectors from different embedding models are never compared.

## RAG / LLM path and deterministic fallback (`backend/app/rag/`)

1. **Retrieval** (`retriever.py`) runs for every control with assessability `automatic` or `partial`, with or without
   an LLM: cosine similarity plus a tag-overlap boost, and chunks containing a deterministic finding mapped to the
   control are included first. Up to `llm_context_chunks` (default 6) chunks per control.
2. **LLM review** (only when `LLM_PROVIDER=gemini`, `GEMINI_API_KEY` is set, and the audit's `analysis_mode` is not
   `deterministic`): up to `llm_max_controls_per_audit` controls (default 25), prioritised by number of findings,
   are sent to Gemini with structured-JSON output, `llm_max_concurrency` at a time.
3. **Safety** (`llm.py`): a pre-flight check refuses any prompt that still contains a recognisable secret
   (`blocked_unsafe`). The client retries with backoff, enforces a process-wide rate limit, records token usage,
   and caches responses in Redis (or in-process) for `llm_cache_ttl_s` (default 7 days).
4. **Validation** (`validator.py`): responses are schema-checked; each LLM finding's citation (file, lines, quote) is
   checked against the evidence blocks actually sent. Findings without a verifiable citation are `rejected`.
5. **Merge** (`_merge_llm` in `pipeline.py`): the LLM can only change a control's status when it has a
   citation-verified finding, and the result is marked `deterministic+llm` with low confidence and "requires human
   verification" wording. Otherwise its summary is appended to the rationale.

Without a key, or when the client cannot be created, `rag_analysis` records mode `deterministic` and the report
relies on scanner findings and deterministic assessments only. LLM errors for individual controls are recorded as
`llm_unavailable` on that control; the audit continues.

## Reporting (`backend/app/reporting/`)

- `builder.py` builds the canonical report dict (schema `1.0`): audit metadata, executive summary, findings with
  priority scores, control assessments, framework coverage, remediation plan, security events, limitations and a
  disclaimer. `compare_reports` diffs two reports.
- `exporters.py` renders JSON, HTML (Jinja2 template `templates/report.html.j2`), PDF, and a Markdown summary (used by
  the CLI and GitHub step summary).
- The server stores the report once in `reports.content` and renders exports on request. The HTML export is served
  with a CSP that blocks scripts and external loads.

## CLI vs server

| Aspect | Server (worker) | CLI (`python -m app.cli scan`) |
|---|---|---|
| Ingestion | ZIP extraction or git clone into `/data/workspaces` | Reads a local directory in place |
| Vector store | `PgVectorStore` (persistent, embedding reuse across snapshots) | `InMemoryVectorStore` (discarded after the run) |
| Reporter | `DbReporter` writes stage rows and progress | `ConsoleReporter` prints stage status to stderr |
| Cancellation | Polls `audits.cancel_requested` | None |
| Output | Database rows, exports via API | `autoaudit-report.json`, `autoaudit-report.html`, `autoaudit-summary.md`, optional `--pdf` |
| LLM | Per audit `analysis_mode` | Used if a key is set, unless `--no-llm` |
| Exit code | n/a | `1` if `--fail-on` threshold is hit (default `none`), `3` if the audit failed or no report was produced, `2` for a bad path |

The CLI also appends the Markdown summary to `GITHUB_STEP_SUMMARY` and writes outputs to `GITHUB_OUTPUT` when those
are set.

## Frontend (`frontend/src/`)

| Path | Contents |
|---|---|
| `main.tsx`, `App.tsx` | Entry and routes: `/` (home), `/login`, `/register`, and authenticated routes under the layout: `dashboard`, `repositories`, `repositories/:id`, `audits`, `audits/:id/:tab?`, `findings/:id`, `frameworks/:id?`, `settings` |
| `lib/api.ts` | Typed fetch client; cookie session plus CSRF header; no token in JS storage |
| `lib/auth.tsx`, `lib/theme.ts`, `lib/types.ts`, `lib/utils.ts` | Session context, light/dark theme, API types, helpers |
| `pages/` | One component per route; `pages/audit/` holds the audit tabs: `AuditOverview`, `FindingsExplorer`, `ControlsView`, `ReportView`, `CompareView` |
| `components/` | `Layout`, `StartAuditDialog`, `badges`, `charts`, and shared primitives in `ui/index.tsx` |
| `nginx.conf` | SPA fallback, long-cache `/assets/`, security headers and CSP for the SPA, `/api/` proxy (body limit 110 MB, read timeout 120 s) |
| `e2e/ui-e2e.mjs`, `src/__tests__/` | UI end-to-end script (also produces `docs/screenshots/`) and Vitest unit tests |
