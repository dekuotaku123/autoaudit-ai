# AutoAudit.AI

**Scan a code repository, map every finding to SOC 2, HIPAA and ISO 27001 controls, and get evidence an auditor can check.**

AutoAudit.AI runs secret detection, static analysis, dependency advisories and infrastructure-as-code checks on a repository. Every finding carries the file, the line and the scanners that agreed on it, and is mapped to the controls it affects across 200 controls in three frameworks. Secrets are redacted before anything is stored, indexed, sent to an LLM or reported. Uploaded code is analysed, never executed.

> **Compliance assistance, not certification.** AutoAudit.AI points out potential gaps and supporting evidence in one repository snapshot. It is not an audit opinion, and the absence of a finding does not prove a control is met.

<p align="center">
  <img src="docs/screenshots/00-home.png" alt="AutoAudit.AI homepage" width="900">
</p>

## Demo video

▶️ **[Watch the 3-minute demo video](https://drive.google.com/file/d/1k2EzT9ohIE9eiUA4Zs4sfgHE6vLM3vM_/view?usp=sharing)**: sign up, connect GitHub with OAuth, upload a repository, run an audit with Gemini analysis, review redacted findings, triage, and export a report. Every screen is the real app running locally.

## What it does

| | |
|---|---|
| **Find** | Gitleaks plus custom secret detectors, Semgrep, Bandit, Python AST rules, OSV.dev dependency advisories, Dockerfile / Compose / Kubernetes / Terraform / CI checks |
| **Map** | 61 SOC 2, 46 HIPAA and 93 ISO 27001 controls (paraphrased, attributed summaries). Each control is assessed as *potential gap*, *evidence of implementation*, *needs human verification* or *not assessable from code* |
| **Explain** | Optional Gemini analysis over a pgvector index of the redacted code (RAG). LLM claims are accepted only when their citations check out against the repository, and are always flagged for human review |
| **Protect** | Secrets and PII are redacted as `[REDACTED:type:hash]` before indexing, prompts, reports and logs. ZIP-bomb, path-traversal and SSRF defences. Multi-tenant with role-based access |
| **Triage** | Status changes with required justification and full history; every action lands in an audit log |
| **Report** | JSON, HTML, PDF and Markdown reports with an executive summary, per-control rationale and a prioritised remediation plan; compare two audits of the same repository |
| **Automate** | A CLI and a GitHub Action that write a job summary, upload the reports and only block a merge when you set a threshold |

It works without any API key. The LLM step is optional; without a key, audits run in deterministic mode.

## Screenshots

| Audit overview | Finding detail (secret redacted) |
|---|---|
| ![Audit overview](docs/screenshots/05-audit-overview.png) | ![Finding detail](docs/screenshots/07-finding-detail.png) |
| **Findings explorer** | **Control assessment** |
| ![Findings](docs/screenshots/06-findings.png) | ![Controls](docs/screenshots/08-controls.png) |
| **Report** | **Dashboard** |
| ![Report](docs/screenshots/09-report.png) | ![Dashboard](docs/screenshots/10-dashboard.png) |

## Quick start

Requirements: Docker with Compose v2, about 5 GB of free RAM.

```bash
git clone https://github.com/dekuotaku123/autoaudit-ai.git
cd autoaudit-ai
cp .env.example .env                 # optional: set GEMINI_API_KEY to enable LLM analysis
docker compose up -d --build         # db, redis, api, worker, web
```

Open **http://localhost:8080**, create an account, and upload a ZIP of a repository (or paste a public GitHub, GitLab or Bitbucket URL). To try it on the bundled intentionally vulnerable sample:

```bash
python scripts/make_sample_zip.py sample_repositories/vulnerable-clinic-app clinic.zip
```

Or let the app seed a demo account, the sample repository and one real audit for you: set `DEMO_MODE=true` and `DEMO_PASSWORD=...` in `.env` before `docker compose up`, then sign in as `demo@example.com`.

## Command line

The CLI runs the same engine with an in-memory vector store. No database or Redis needed.

```bash
cd backend
python -m venv .venv && .venv/bin/pip install -r requirements.txt     # Windows: .venv\Scripts\pip
AUTOAUDIT_CONTROLS_DIR=../compliance_controls \
  .venv/bin/python -m app.cli scan ../sample_repositories/vulnerable-clinic-app \
  --frameworks soc2,hipaa,iso27001 --out-dir report --fail-on critical --pdf
```

On the sample this finishes in under a second in deterministic mode (no Semgrep/Gitleaks installed locally) and writes `autoaudit-report.{json,html,pdf}` and `autoaudit-summary.md`. The full set of scanners runs inside the Docker image.

## GitHub Action

```yaml
jobs:
  autoaudit:
    uses: dekuotaku123/autoaudit-ai/.github/workflows/autoaudit-reusable.yml@main
    permissions:
      contents: read
    with:
      fail-on: high
```

By default the scan never fails the build; set `fail-on` to opt in. Inputs, outputs and token scopes are in [github-actions/autoaudit/README.md](github-actions/autoaudit/README.md).

## Architecture

```mermaid
flowchart LR
  U[Browser] --> W[nginx + React SPA]
  W -->|/api| A[FastAPI]
  A --> P[(PostgreSQL 16 + pgvector)]
  A -->|enqueue| R[(Redis)]
  R --> K[Celery worker]
  K --> E[Audit engine<br/>12-stage DAG]
  E --> P
  E -. optional .-> G[Gemini]
  E -. advisories .-> O[OSV.dev]
```

An audit is a DAG of 12 stages (ingestion, metadata, secret scan, static analysis, dependency scan, IaC scan, code structure, indexing, compliance mapping, RAG analysis, validation, report) with retries, timeouts and cancellation. Independent stages run in parallel. Details are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

| Layer | Tech |
|---|---|
| Backend | Python 3.12, FastAPI, SQLAlchemy 2, Alembic, Pydantic 2 |
| Jobs | Celery 5 + Redis (idempotent tasks, per-audit lock, late acks) |
| Data | PostgreSQL 16 + pgvector |
| Analysis | Semgrep, Bandit, Gitleaks, OSV.dev, tree-sitter, custom rule engine |
| LLM (optional) | Google Gemini with structured output and citation verification |
| Frontend | React 18, TypeScript, Tailwind, Radix UI, TanStack Query, Recharts |
| Delivery | Docker Compose, nginx, GitHub Actions |

## Documentation

| Doc | Contents |
|---|---|
| [ARCHITECTURE.md](docs/ARCHITECTURE.md) | Components, audit flow, data model, tenancy, RAG path |
| [SECURITY.md](docs/SECURITY.md) | Threat model, defences, known limitations, reporting a vulnerability |
| [REDACTION.md](docs/REDACTION.md) | What is redacted, where, and what is not guaranteed |
| [SEVERITY.md](docs/SEVERITY.md) | Severity, confidence, de-duplication and priority scoring |
| [FRAMEWORKS.md](docs/FRAMEWORKS.md) | Control catalogues, statuses, evidence coverage, adding a framework |
| [DEPLOYMENT.md](docs/DEPLOYMENT.md) | Configuration reference, HTTPS, backups, upgrades, demo mode |
| [PROJECT_PROGRESS.md](PROJECT_PROGRESS.md) | What is built and verified, bugs found and fixed, known limitations |

## Testing

```bash
# backend: unit, security, end-to-end and integration tests (needs the compose db and redis running)
MSYS_NO_PATHCONV=1 docker run --rm --network autoaudit_default \
  -v "$PWD/backend:/app" -v "$PWD/compliance_controls:/app/compliance_controls:ro" \
  -v "$PWD/sample_repositories:/samples:ro" -w /app \
  -e SAMPLE_REPO=/samples/vulnerable-clinic-app -e AUTOAUDIT_CONTROLS_DIR=/app/compliance_controls \
  -e REDIS_URL=redis://redis:6379/1 autoaudit-backend:latest python -m pytest tests -q

# frontend
cd frontend && npm ci && npx tsc -b && npx vitest run && npm run build
```

`frontend/e2e/ui-e2e.mjs` drives the whole UI with Playwright against the running stack. It also regenerates the screenshots above. The security tests check that none of the dummy secrets planted in the sample repository appears in any API response, index row, report or snippet.

## Project layout

```
backend/              FastAPI app, audit engine, scanners, redaction, indexing, RAG, reporting, workers, tests
compliance_controls/  SOC 2, HIPAA and ISO 27001 control catalogues (YAML)
frontend/             React + TypeScript SPA, nginx config, unit and E2E tests
github-actions/       Composite GitHub Action and examples
sample_repositories/  Intentionally vulnerable sample app (dummy credentials only)
scripts/              Sample ZIP builder, API smoke test, demo video recorder
docs/                 Architecture, security, redaction, severity, frameworks, deployment
```

## Limitations

- Static analysis has false positives and false negatives. Every finding should be triaged by an engineer.
- Policies, training, vendor management and other organizational controls cannot be assessed from code; they are marked for human verification.
- Evidence coverage is the share of controls the code could say something about. It is **not** a compliance percentage.
- See [PROJECT_PROGRESS.md](PROJECT_PROGRESS.md#4-known-limitations-honest) for the full, honest list.
