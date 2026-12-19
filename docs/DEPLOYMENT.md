# Deploying AutoAudit.AI (single host, docker compose)

This guide covers running the full stack on one Linux host with `docker compose`. For how the pieces fit together,
see [ARCHITECTURE.md](ARCHITECTURE.md).

## 1. What gets deployed

| Service | Image | Memory limit | Notes |
|---|---|---|---|
| `db` | `pgvector/pgvector:pg16` | 1 GB | Volume `pgdata`. Port `127.0.0.1:${DB_HOST_PORT:-5433}` on the host (loopback only) |
| `redis` | `redis:7.4-alpine` | 320 MB | No persistence (`--save ""`, `--appendonly no`), `maxmemory 256mb`, `allkeys-lru` |
| `api` | `autoaudit-backend:latest` (built from `backend/Dockerfile`) | 1 GB | Runs migrations, seeds controls, optionally seeds the demo, then uvicorn on 8000 (internal only) |
| `worker` | `autoaudit-backend:latest` | 2 GB | `celery ... worker --concurrency=${WORKER_CONCURRENCY:-2} -Q audits --max-tasks-per-child=20` |
| `web` | `autoaudit-frontend:latest` (built from `frontend/Dockerfile`) | 128 MB | nginx on 8080; published on `${WEB_BIND:-127.0.0.1}:${WEB_PORT:-8080}` |

`api` and `worker` share the volume `workspaces` mounted at `/data` (uploads in `/data/uploads`, temporary
extracted sources in `/data/workspaces`).

## 2. Prerequisites and sizing

- A Linux host with Docker Engine and the Docker Compose v2 plugin (`docker compose`, not `docker-compose`).
- CPU architecture `amd64` or `arm64` (the backend image build only supports these for the Gitleaks binary).
- Memory: the container limits above add up to about 4.4 GB. Containers may use less, but the worker is the
  component most likely to need its 2 GB while Semgrep and other scanners run.
- Disk: room for the images, the `pgdata` volume (findings, reports, code-chunk embeddings) and the `workspaces`
  volume (stored ZIP uploads plus sources extracted during audits).
- Outbound network access: during the build (Docker Hub, GitHub releases for Gitleaks, PyPI, npm) and at runtime
  for git clones (`GIT_ALLOWED_HOSTS`), OSV.dev (`OSV_ENABLED`) and Gemini (if `GEMINI_API_KEY` is set).

**Worker concurrency.** `WORKER_CONCURRENCY` is the number of Celery worker processes, i.e. how many audits run at
the same time. Each audit additionally runs up to 4 pipeline stages in parallel threads (`stage_concurrency`).
All processes share the worker's 2 GB limit, so raise `WORKER_CONCURRENCY` only together with the memory limit.
Independently, the API allows at most 3 queued or running audits per organization.

## 3. Quick start

```bash
git clone <your-fork-url> aiaudit && cd aiaudit
cp .env.example .env
# edit .env: at minimum set SECRET_KEY and POSTGRES_PASSWORD
python -c "import secrets;print(secrets.token_urlsafe(48))"   # one way to generate SECRET_KEY
docker compose up -d --build
docker compose ps
curl -fsS http://127.0.0.1:8080/api/health
```

Open `http://<host>:8080` locally (or your HTTPS domain, see section 5) and register an account.

## 4. Configuration reference

`docker compose` reads `.env` from the project directory and substitutes the values into `docker-compose.yml`.
The backend itself reads settings from its container environment (`backend/app/core/config.py`). `.env` is excluded
from the image by `.dockerignore`, so **a variable only reaches the api and worker if `docker-compose.yml` passes it**
(the `x-backend-env` block).

### 4.1 Variables passed to the api and worker

| Variable | Default | What it does |
|---|---|---|
| `APP_ENV` | `development` | `development`, `test` or `production`. In `production`: startup fails unless `SECRET_KEY` is set to a non-default value of at least 32 characters; the session cookie gets the `Secure` flag (so the site must be served over HTTPS); the API sends `Strict-Transport-Security` |
| `SECRET_KEY` | dev-only placeholder | Signs session JWTs and derives the key that encrypts stored GitHub tokens. Changing it logs everyone out and makes stored GitHub connections undecryptable (reconnect GitHub) |
| `POSTGRES_PASSWORD` | `autoaudit-local-dev` | Used both to initialise the `db` container and in the backend `DATABASE_URL`. Postgres only applies it when the `pgdata` volume is first created |
| `LLM_PROVIDER` | `gemini` | `gemini` or `none`. `none` forces deterministic mode |
| `GEMINI_API_KEY` | empty | Optional. Empty means deterministic mode: no LLM review, local hashing embeddings |
| `GEMINI_MODEL` | `gemini-3.5-flash-lite` | Model for control review |
| `GEMINI_EMBEDDING_MODEL` | `gemini-embedding-2` | Embedding model when a key is configured |
| `CORS_ORIGINS` | `http://localhost:8080,http://localhost:5173` | Comma-separated origins allowed by the API's CORS middleware. Set to your public origin |
| `FRONTEND_URL` | `http://localhost:8080` | Where the GitHub OAuth callback redirects the browser afterwards (`<FRONTEND_URL>/repositories?github=connected`) |
| `ALLOW_REGISTRATION` | `true` | `false` makes `POST /api/auth/register` return 403 |
| `GITHUB_CLIENT_ID` | empty | GitHub OAuth App client id (optional) |
| `GITHUB_CLIENT_SECRET` | empty | GitHub OAuth App client secret (optional) |
| `GITHUB_OAUTH_REDIRECT_URL` | `http://localhost:8080/api/github/callback` | OAuth callback URL; must match the OAuth App setting |
| `OSV_ENABLED` | `true` | Query OSV.dev for known-vulnerable dependencies |
| `DEMO_MODE` | `false` | `true` seeds a demo workspace when the api container starts (section 7) |
| `DEMO_EMAIL` | `demo@example.com` | Demo user email |
| `DEMO_PASSWORD` | empty | Demo user password. Empty: a random one is generated and printed once in the api log |
| `LOG_LEVEL` | `INFO` | Backend log level |

Set by `docker-compose.yml` directly (not from `.env`): `DATABASE_URL`
(`postgresql+psycopg://autoaudit:<POSTGRES_PASSWORD>@db:5432/autoaudit`), `REDIS_URL` (`redis://redis:6379/0`),
`WORKSPACE_DIR=/data/workspaces`, `UPLOAD_DIR=/data/uploads`. The image sets `AUTOAUDIT_CONTROLS_DIR`.

### 4.2 Variables used only by docker compose

| Variable | Default | What it does |
|---|---|---|
| `WEB_PORT` | `8080` | Host port for the `web` service |
| `WEB_BIND` | `127.0.0.1` | Host address the `web` port binds to. Keep `127.0.0.1` behind a reverse proxy; `0.0.0.0` exposes plain HTTP on all interfaces |
| `DB_HOST_PORT` | `5433` | Loopback host port for Postgres (development convenience) |
| `WORKER_CONCURRENCY` | `2` | Celery worker processes (concurrent audits) |

### 4.3 Variables in `.env.example` that the default compose file does not pass through

These backend settings are passed through from `.env` by `docker-compose.yml`:

| Setting | Default | Meaning |
|---|---|---|
| `GIT_ALLOWED_HOSTS` | `github.com,gitlab.com,bitbucket.org` | Hosts allowed for git URL repositories |
| `MAX_UPLOAD_MB` | `100` | Maximum ZIP upload size. nginx caps request bodies at 110 MB, so raise `client_max_body_size` in `frontend/nginx.conf` too if you go higher |
| `LLM_MAX_CONTROLS_PER_AUDIT` | `25` | Controls sent to the LLM per audit |
| `LLM_REQUESTS_PER_MINUTE` | `30` | LLM request rate limit |
| `LLM_MAX_CONCURRENCY` | `2` | Parallel LLM requests per audit |

Other backend settings in `backend/app/core/config.py` keep their defaults unless you add them to the `x-backend-env`
block in `docker-compose.yml`.

## 5. HTTPS with a reverse proxy (Caddy example)

With `APP_ENV=production` the session cookie is `Secure`, so browsers only send it over HTTPS: logging in over plain
HTTP will appear to succeed and then return to the login page. Put a TLS-terminating proxy in front of the `web`
port, which by default listens only on `127.0.0.1:8080`.

Example with Caddy installed on the host (it obtains certificates automatically when the domain's DNS points at
the host and ports 80/443 are reachable):

```
# /etc/caddy/Caddyfile
audit.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

Matching `.env` values:

```
APP_ENV=production
SECRET_KEY=<at least 32 random characters>
POSTGRES_PASSWORD=<strong password, set before the first start>
CORS_ORIGINS=https://audit.example.com
FRONTEND_URL=https://audit.example.com
GITHUB_OAUTH_REDIRECT_URL=https://audit.example.com/api/github/callback
WEB_BIND=127.0.0.1
WEB_PORT=8080
ALLOW_REGISTRATION=false   # after creating your accounts, if the instance is public
```

Then `docker compose up -d` (compose recreates containers whose configuration changed) and reload Caddy.

The `web` nginx accepts request bodies up to 110 MB and waits up to 120 s for API responses. If your proxy has
lower limits, uploads near `MAX_UPLOAD_MB` will fail at the proxy.

## 6. GitHub OAuth (optional)

Without it, users can still add public repositories by URL and upload ZIP files.

1. Create an **OAuth App** (not a GitHub App) at https://github.com/settings/applications/new.
2. Homepage URL: your site, e.g. `https://audit.example.com` (locally: `http://localhost:8080`).
3. Redirect URI (older forms call it "Authorization callback URL"): `https://audit.example.com/api/github/callback`
   (locally: `http://localhost:8080/api/github/callback`). Leave wildcard matching and device flow off.
   **Turn off "Expire user access tokens"**: the backend has no refresh-token handling.
4. Put the client id and secret in `GITHUB_CLIENT_ID` / `GITHUB_CLIENT_SECRET`, set `GITHUB_OAUTH_REDIRECT_URL`
   to the same callback URL and `FRONTEND_URL` to the site origin, then `docker compose up -d`.

The app requests the scopes `repo read:user`. Tokens are stored encrypted (derived from `SECRET_KEY`).

## 7. Demo mode

With `DEMO_MODE=true`, the api container's start command runs, in order:

```
alembic upgrade head
python -m app.scripts.seed_controls
python -m app.scripts.seed_demo        # only when DEMO_MODE=true
uvicorn app.main:app --host 0.0.0.0 --port 8000 --proxy-headers
```

`seed_demo` (`backend/app/scripts/seed_demo.py`):

- creates the user `DEMO_EMAIL` with an owner membership in an organization named "Demo Workspace", if that user does
  not exist;
- adds the bundled sample `vulnerable-clinic-app` (intentionally vulnerable, DUMMY credentials only) as a ZIP
  repository marked as demo, if the organization has no demo repository yet;
- runs one real audit (frameworks HIPAA, ISO 27001, SOC 2) in-process, without the worker, if the demo repository
  has no completed audit yet. It is deterministic unless `GEMINI_API_KEY` is set.

It is idempotent: on later starts it reuses the existing user, organization and repository and skips the audit.
If `DEMO_PASSWORD` is empty, a password is generated and printed once, only on the run that creates the user:

```bash
docker compose logs api | grep "'password'"
```

The seeder runs in the background after migrations, while uvicorn starts, so it never delays the healthcheck; the
demo audit appears a few seconds later. If seeding fails, the error is logged (`docker compose logs api`) and the API
keeps running.

You can also run the seeder manually at any time, regardless of `DEMO_MODE`:

```bash
docker compose exec api python -m app.scripts.seed_demo
```

If the instance is public, set `DEMO_PASSWORD` explicitly (anyone with the demo credentials has owner rights in the
demo organization) and consider `ALLOW_REGISTRATION=false`.

## 8. Optional: Gemini

Set `GEMINI_API_KEY` (and optionally `GEMINI_MODEL`, `GEMINI_EMBEDDING_MODEL`) and run `docker compose up -d`.
Without a key, audits run in deterministic mode: all scanners, control mapping, retrieval with local hashing
embeddings, and reports still work; only the LLM review step is skipped. Users can also choose deterministic mode
per audit. Prompts that still contain a detectable secret are never sent.

## 9. Backups

What to back up:

| Item | Where | Why |
|---|---|---|
| Database | volume `autoaudit_pgdata` | Users, repositories, audits, findings, reports, embeddings |
| Uploaded archives | `/data/uploads` in volume `autoaudit_workspaces` | Needed to re-audit ZIP repositories |
| `.env` | project directory | In particular `SECRET_KEY` (sessions, encrypted GitHub tokens) and `POSTGRES_PASSWORD` |

Database dump (custom format) and restore:

```bash
docker compose exec -T db pg_dump -U autoaudit -d autoaudit -Fc > autoaudit-$(date +%F).dump

# restore into a running stack (stop api/worker first)
docker compose stop api worker
docker compose exec -T db pg_restore -U autoaudit -d autoaudit --clean --if-exists < autoaudit-YYYY-MM-DD.dump
docker compose start api worker
```

Uploaded archives:

```bash
docker run --rm -v autoaudit_workspaces:/data -v "$PWD":/backup alpine \
  tar czf /backup/autoaudit-uploads-$(date +%F).tgz -C /data uploads
```

Redis holds no durable state (queue, locks, rate-limit counters, LLM cache) and is not backed up.

## 10. Upgrading

```bash
git pull
docker compose up -d --build
```

On start the api runs `alembic upgrade head` (database migrations) and `seed_controls` (upserts the control
catalogue from `compliance_controls/*.yaml`). Take a database backup before upgrading, and preferably upgrade when
no audits are running.

## 11. Troubleshooting

| Symptom | Check |
|---|---|
| Something is not running | `docker compose ps`, then `docker compose logs -f api` / `worker` / `web` / `db` |
| Health | `curl -fsS http://127.0.0.1:8080/api/health` returns `{"status":"ok",...}`; 503 means the database is unreachable |
| Full status | Signed in, `GET /api/system/status` (also shown in the UI settings) reports database and pgvector, Redis, queue length, worker count, scanner binaries, LLM and OAuth configuration |
| api exits at start with a `SECRET_KEY` error | `APP_ENV=production` requires `SECRET_KEY` of at least 32 characters that is not the dev placeholder |
| Login "works" but you are immediately signed out | `APP_ENV=production` over plain HTTP; serve via HTTPS (section 5) |
| Audits stay `queued` | Worker not running or unhealthy: `docker compose logs worker` |
| "job queue unavailable" (HTTP 503) when starting an audit | Redis unreachable from the api |
| HTTP 429 when starting an audit | 3 audits already queued/running in the organization, or the hourly limit was reached |
| Database authentication fails after changing `POSTGRES_PASSWORD` | The password is only applied when `pgdata` is created; change it inside Postgres or restore into a fresh volume |
| Validate the compose file | `docker compose config` |

## 12. Low/zero-cost hosting notes

The stack needs PostgreSQL with the pgvector extension, Redis, a long-running Celery worker that runs scanners as
subprocesses, and persistent disk for the database and uploads. That combination fits a single virtual machine
running `docker compose` best; platforms that only run short-lived web processes, or that provide Postgres without
pgvector, do not fit without changes.

Free tiers from cloud and hosting providers change often, and some require a payment card at signup. Check the
current terms, resource limits and card requirements at signup before planning around any of them.

If you only need to show the project, the CLI (`python -m app.cli scan PATH`, also used by the GitHub Action in
`github-actions/autoaudit`) runs the same engine without a server, and a local `docker compose up` with
`DEMO_MODE=true` produces a populated demo workspace.
