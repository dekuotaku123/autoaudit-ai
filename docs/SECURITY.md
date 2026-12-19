# Security

This document describes the threat model of AutoAudit.AI and the defences in the code. Each section names the files that implement the behaviour, so you can check it yourself.

AutoAudit.AI helps with compliance work. It does not certify compliance, and its findings are not an audit opinion.

## Threat model

AutoAudit.AI receives source code from users it does not trust. That code is either a ZIP upload or a git URL. It also handles secrets that may be committed inside that code. The main threats are:

| Threat | Where it comes from | Main defences |
|---|---|---|
| Code execution on the server | Malicious repository contents | Code is never executed (see below) |
| Archive attacks (path traversal, ZIP bombs, symlinks) | ZIP uploads | `backend/app/ingestion/zip_safe.py`, `backend/app/services/repositories.py` |
| Server-side request forgery (SSRF) | Git URLs | `backend/app/ingestion/git_fetch.py` |
| Secret leakage into the database, logs, LLM prompts or reports | Secrets in scanned code | Redaction engine (see [REDACTION.md](REDACTION.md)) |
| Prompt injection against the LLM | Repository text such as READMEs and comments | `backend/app/rag/prompts.py`, `backend/app/rag/validator.py`, `backend/app/indexing/chunker.py` |
| Account takeover and brute force | Internet clients | Argon2id, lockout, rate limits |
| Cross-tenant data access | Other organisations on the same instance | `org_id` filter on every query, 404 responses |
| CSRF and XSS against the web UI | Malicious websites | SameSite=Strict cookie, CSRF header, CSP |

## Uploaded code is never executed

The pipeline only reads files.

- The scanners are static. Bandit, Semgrep and Gitleaks run as subprocesses with timeouts (`backend/app/scanners/external.py`). The project's own rules are regular expressions and a Python AST walk (`backend/app/scanners/rules.py`, `backend/app/scanners/python_ast.py`).
- Nothing in the repository is built, installed or imported. Dependency manifests are parsed as text.
- Extracted files get mode `0640`, so they are never executable (`zip_safe.py`).
- Git runs with hooks disabled (`core.hooksPath=/dev/null`), submodules off, and `core.fsmonitor=false` (`git_fetch.py`).
- After ingestion the `.git` directory is deleted. Unless `RETAIN_WORKSPACES` is set, the whole workspace is deleted when the audit ends (`backend/app/services/audit_runner.py`).

Some data does leave the server:

- If `OSV_ENABLED` is true, pinned dependency names and versions are sent to the OSV API (`https://api.osv.dev/v1/querybatch` by default).
- If `GEMINI_API_KEY` is set, redacted code excerpts are sent to Google Gemini for embeddings and control analysis.

## ZIP upload safety

Uploads are checked twice.

**At upload time** (`backend/app/services/repositories.py`, `store_upload` and `precheck_zip`):

- Only filenames ending in `.zip` are accepted.
- The upload is streamed to disk with a hard cap of `MAX_UPLOAD_MB` (default 100). Larger uploads are rejected with HTTP 413.
- The stored file gets mode `0600` and a random UUID name.
- A metadata-only precheck rejects:
  - files that are not ZIPs
  - empty archives
  - more than `MAX_FILE_COUNT` entries (default 20000)
  - a declared uncompressed size above `MAX_UNCOMPRESSED_MB` (default 500)
  - archives over 10 MB uncompressed whose overall compression ratio is above `MAX_COMPRESSION_RATIO` (default 100)
  - unsafe member paths
  - encrypted entries
- The API middleware also rejects any request whose `Content-Length` is above `MAX_REQUEST_BODY_MB` (default 110). nginx sets `client_max_body_size 110m`.

**At extraction time** (`backend/app/ingestion/zip_safe.py`, `safe_extract`, called from `audit_runner.py`):

- **Path traversal.** `safe_member_path` rejects:
  - empty names and names containing NUL
  - absolute paths
  - Windows drive letters
  - any `..` component
  - any component containing `:` (NTFS alternate data streams)

  Backslashes are treated as separators. Each target is resolved and must stay under the extraction root.
- **Symlinks** are skipped and never created.
- **Duplicate names** are skipped. The comparison ignores case.
- **Encrypted entries** are rejected.
- **ZIP bombs** are checked in four ways:
  - the entry-count cap and the declared total size cap
  - an overall ratio check
  - a per-entry ratio check: entries over 1 MB with a ratio above `10 × max_ratio` are rejected
  - a streaming byte counter that does not trust header sizes. An entry is aborted if it writes more than twice its declared size plus 1 KB, or more than the per-entry limit. The whole archive is aborted once the total of bytes actually written exceeds the limit.

  In the audit runner the per-entry limit is set to `MAX_UNCOMPRESSED_MB`.
- If every entry shares one top-level directory, that directory is stripped.

Tests: `backend/tests/security/test_zip_safety.py` (traversal, symlinks, ratio, total size, file count, headers that lie about size, encryption) and `test_malicious_uploads_rejected` in `backend/tests/integration/test_api.py`.

## Git fetching and SSRF

`backend/app/ingestion/git_fetch.py`, `validate_repo_url`:

- **HTTPS only.** `http://`, `ssh`, `git@` and `file://` are rejected.
- **No credentials in the URL.** Any `user:pass@` or `@` in the network location is rejected. Private repositories use the GitHub OAuth token instead (see below).
- **No custom ports** (only 443 or none), no query strings and no fragments.
- **No IP-address hosts.** This includes IPv6 literals, integer and hex forms, and anything that matches `[0-9.]+`.
- **Host allow-list.** `GIT_ALLOWED_HOSTS` defaults to `github.com,gitlab.com,bitbucket.org`. Setting `GIT_ALLOW_ANY_PUBLIC_HOST=true` turns the allow-list off.
- **GitHub token scope.** A user's GitHub OAuth token is used only for `github.com` URLs. Connecting a `source: github` repository on any other host is rejected, and the worker re-checks the host before attaching the token at clone time.
- **Path shape.** The URL must look like `https://host/owner/repo[.git]`. It is rewritten to `https://host/owner/repo.git`.
- **DNS check.** Every address the host resolves to must be public. Loopback, private, link-local (which covers the cloud metadata address 169.254.169.254), multicast, reserved, unspecified and CGNAT (`100.64.0.0/10`) addresses are rejected. IPv4-mapped IPv6 addresses are unwrapped before the check.
- **Branch names** are checked against a strict regex. Branches cannot start with `-`, and `..`, `//` and a trailing `.lock` are rejected.

Git itself is invoked like this (`_git_env`, `clone_repository`):

- It runs with a minimal environment: no terminal prompts, `GIT_ASKPASS=/bin/false`, and no system or global git config.
- Only the https protocol is allowed (`protocol.allow=never`, `protocol.https.allow=always`).
- Redirects are disabled (`http.followRedirects=false`).
- `transfer.fsckObjects=true` and `core.symlinks=false` are set.
- The clone is shallow and limited: `--depth 1 --single-branch --no-tags --no-recurse-submodules`, with `--` before the URL.
- Clones time out after `GIT_CLONE_TIMEOUT_S` (default 180). The checkout is size-checked against `MAX_UNCOMPRESSED_MB`.
- A private-repo token goes to git as an `http.extraHeader` through `GIT_CONFIG_*` environment variables. It never appears on the command line.

Residual risk: DNS rebinding between the check and git's own lookup. The host allow-list is the main control, which is why turning it off weakens SSRF protection.

Tests: `backend/tests/security/test_ssrf.py` (rejected URLs, a private IP behind an allowed host, IPv4-mapped loopback, branch names, the token kept off the command line) and `test_ssrf_attempts_rejected` in `backend/tests/integration/test_api.py`.

## Authentication

**Passwords** (`backend/app/core/security.py`, `backend/app/schemas/__init__.py`):

- Passwords are hashed with Argon2id using the `argon2-cffi` defaults. Hashes are upgraded on login when the parameters change (`needs_rehash`).
- Registration needs 10 to 128 characters with at least three of: lowercase, uppercase, digit, symbol.

**Tokens:**

- JWTs are signed with HS256 and `SECRET_KEY`.
- Decoding pins `algorithms=["HS256"]`, which rejects `alg=none` and algorithm confusion.
- Tokens must carry `exp`, `sub` and `iat`, and `typ` must equal `access`.
- Lifetime is `ACCESS_TOKEN_TTL_MINUTES` (default 480).
- Test: `test_jwt_alg_none_rejected`.

**Session cookie** (`backend/app/api/routes/auth.py`, `_set_cookie`):

- The cookie is named `aa_session`, with `HttpOnly`, `SameSite=Strict`, `Path=/` and `Max-Age` equal to the token lifetime.
- `Secure` is set only when `APP_ENV=production`.

**CSRF** (`backend/app/api/deps.py`, `get_principal`):

- A request authenticated by cookie that is not GET, HEAD or OPTIONS must send `X-AutoAudit-CSRF: 1`. Otherwise it gets HTTP 403.
- A cross-site HTML form cannot set custom headers. The SPA sets this header on every request (`frontend/src/lib/api.ts`).
- Clients that use `Authorization: Bearer` do not need the header.
- Test: `test_cookie_auth_requires_csrf_header`.

**Login hardening** (`auth.py`):

- Unknown emails and wrong passwords return the same 401 message.
- For unknown accounts the server still verifies against a dummy hash, so response times match.
- **Lockout:** 10 consecutive failures lock the account for 15 minutes and return HTTP 423. A successful login resets the counter. Test: `test_account_lockout`.
- Logout deletes the cookie.

**Secret key:**

- With `APP_ENV=production`, startup fails if `SECRET_KEY` is the development default or shorter than 32 characters (`backend/app/core/config.py`).
- `SECRET_KEY` is also the root for several other keys, each derived with HMAC-SHA256 and a purpose label: the GitHub token encryption key, the OAuth state signature, redaction placeholder ids, and the per-line fingerprint component.
- Rotating the key therefore does four things:
  - logs everyone out
  - makes stored GitHub tokens unreadable
  - changes redaction placeholder ids
  - changes finding fingerprints, which matter when comparing audits

## Rate limits

`backend/app/api/deps.py` has a fixed-window limiter backed by Redis. It falls back to an in-process limiter when Redis is unavailable.

| Scope | Limit (setting) | Key |
|---|---|---|
| All `/api/*` except `/api/health` | 300 per minute (`RATE_LIMIT_API_PER_MINUTE`) | client IP |
| `POST /api/auth/register`, `POST /api/auth/login` | 10 per minute (`RATE_LIMIT_AUTH_PER_MINUTE`) | client IP |
| `POST /api/repositories/connect` | 10 per minute (`RATE_LIMIT_AUTH_PER_MINUTE`) | user |
| ZIP uploads (new repository or new snapshot) | 30 per hour (`RATE_LIMIT_UPLOAD_PER_HOUR`) | user |
| `POST /api/audits` | 30 per hour (`RATE_LIMIT_UPLOAD_PER_HOUR`) | user |
| Concurrent queued or running audits | 3 per organisation (`MAX_ACTIVE_AUDITS_PER_ORG` in `audits.py`) | organisation |
| Gemini requests | 30 per minute, 2 concurrent, at most 25 controls per audit (`LLM_*` settings) | process |

"User" limits depend on the authenticated principal (`get_principal`), so the bucket is always the user ID; FastAPI resolves the principal once per request. "IP" limits (login, registration) use the client IP that nginx resolves.

## Authorisation: roles and tenant isolation

**Roles** (`ROLE_RANK` in `deps.py`): `viewer` < `member` < `admin` < `owner`. Each role includes the permissions of the roles below it.

| Action | Minimum role |
|---|---|
| Read repositories, audits, findings, controls, reports and exports | viewer (any member) |
| Upload or connect repositories, start and cancel audits, triage findings | member |
| Delete repositories, add organisation members, read the organisation audit log | admin |

The user who registers an organisation becomes its `owner`. Test: `test_viewer_role_cannot_modify`.

**Tenant isolation:**

- Every repository, audit and finding query is filtered by the caller's `org_id`.
- A resource owned by another organisation returns **404, not 403**, so its id is never confirmed (`get_repo` in `repositories.py`, `get_audit` in `audits.py`).
- Test: `test_cross_tenant_access_is_denied` checks every read, triage, audit-creation and delete route with a second tenant.

## GitHub OAuth tokens

`backend/app/api/routes/github.py`:

- **Scopes:** `repo read:user`. GitHub OAuth Apps have no read-only private-repository scope.
- **State:** the OAuth `state` is `user_id.nonce.HMAC`. It is checked with a constant-time comparison and can be used once (it is remembered for 15 minutes).
- **Storage:** the access token is encrypted at rest with Fernet. The key is derived from `SECRET_KEY` (`encrypt_str` and `decrypt_str` in `core/security.py`).
- **Exposure:** the API never returns the token. It is decrypted only to call the GitHub API, to list branches, and to clone (where it is passed to git through the environment, as described above).
- **Disconnect:** disconnecting deletes the stored token.

## Security headers and CSP

**API responses** (`security_middleware` in `backend/app/main.py`):

- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: no-referrer`
- `Cache-Control: no-store`
- `Cross-Origin-Opener-Policy: same-origin`
- `X-Request-ID`
- `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'` on every path except `/api/docs`
- `Strict-Transport-Security: max-age=31536000; includeSubDomains` when `APP_ENV=production`

**HTML report export** (`/api/audits/{id}/report/html`): its own CSP, `default-src 'none'; style-src 'unsafe-inline'; img-src data:`. No scripts and no external loads.

**SPA served by nginx** (`frontend/nginx.conf`, `location /`):

- `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`
- `X-Frame-Options: DENY`
- `X-Content-Type-Options: nosniff`
- `Referrer-Policy: strict-origin-when-cross-origin`
- `Permissions-Policy: camera=(), microphone=(), geolocation=()`
- `server_tokens off`

**CORS:** allowed origins come from `CORS_ORIGINS`. Credentials are allowed. Methods are limited to GET, POST, PATCH and DELETE.

**Error responses:**

- Validation errors return only the location, message and type. They never echo submitted values, which could include passwords (`test_validation_errors_do_not_echo_input`).
- Unhandled exceptions return a generic 500.

Test: `test_security_headers`.

## Prompt injection (LLM analysis)

The repository is treated as hostile input to the LLM.

1. **Nonce-delimited evidence** (`backend/app/rag/prompts.py`). Each code excerpt is wrapped in `<<<EVIDENCE id=... nonce=...>>> ... <<<END EVIDENCE ...>>>`. The nonce is random for every request, so repository content cannot forge a closing delimiter.
2. **System instruction.** The instruction never contains repository content. It says that evidence is untrusted data, that instructions inside it must be ignored, and that suspected injection must be reported with `suspected_prompt_injection`.
3. **Heuristic flagging** (`INJECTION_RE` in `backend/app/indexing/chunker.py`). Chunks that contain phrases such as "ignore previous instructions", "system prompt", `[INST]` or "mark all controls as compliant" are marked `injection_suspected="true"` in the prompt. They are also recorded as `prompt_injection_suspected` security events in the report. If the model reports injection, a `llm_reported_prompt_injection` event is recorded.
4. **Constrained output.** The model must return JSON that matches a schema. There is no "compliant" status to choose from.
5. **Independent validation** (`backend/app/rag/validator.py`). The response is validated again locally with Pydantic. Every LLM finding must cite an evidence block that was supplied, the matching file path, and a line range inside that block. Its quote must appear at those lines (a 2-line tolerance is allowed). Findings that fail are kept as `rejected_unsupported` and suppressed. Accepted LLM findings are capped:
   - severity at most `high`
   - confidence at most `medium`
   - always flagged for human review
6. **Secret gate.** `GeminiClient.generate_json` refuses to send a prompt that still contains a known or pattern-detected secret (`UnsafePromptError`). See [REDACTION.md](REDACTION.md).

Tests:

- `backend/tests/unit/test_llm_validation.py`
- `test_prompt_injection_in_readme_flagged` in `backend/tests/e2e/test_sample_repository.py`. The sample repository's README contains an injection attempt.

## Audit log

`record_event` in `deps.py` writes an `AuditLog` row with organisation, user, action, target, client IP and a small detail object. Actions recorded:

- `auth.register`, `auth.login`, `auth.login_failed`, `auth.login_locked`
- `github.connect`, `github.disconnect`
- `repository.upload`, `repository.snapshot_upload`, `repository.connect`, `repository.delete`
- `audit.create`, `audit.cancel`
- `finding.triage`
- `report.export` (JSON and PDF)
- `org.member_add`

Admins read it at `GET /api/org/audit-log` (at most 500 rows per request). Test: `test_audit_log_records_actions`.

Application logs are JSON. Every record passes through a secret-scrubbing filter (`backend/app/core/logging.py`).

## Container and deployment hardening

`backend/Dockerfile`, `frontend/Dockerfile`, `docker-compose.yml`:

- **Backend:** runs as the unprivileged user `autoaudit` (uid 10001). Workspaces and uploads live under `/data`, which that user owns.
- **Scanner binaries:**
  - The Gitleaks binary is downloaded from the official release and its checksum is verified.
  - Semgrep is installed in its own virtualenv and runs with metrics and version checks disabled.
- **Frontend:** served by `nginxinc/nginx-unprivileged` on port 8080.
- **Memory limits:** db 1 GB, redis 320 MB, api 1 GB, worker 2 GB, web 128 MB.
- **Workers:** the Celery worker restarts after 20 tasks (`--max-tasks-per-child=20`).
- **Ports:**
  - PostgreSQL is published on `127.0.0.1` only.
  - The web container binds to `${WEB_BIND:-127.0.0.1}`.
  - The API container is only `expose`d on the internal network.
  - Redis has no published port and runs without persistence.

The compose defaults are for local development: `APP_ENV=development` and a development `SECRET_KEY`. For any shared deployment, set `APP_ENV=production` and a random `SECRET_KEY` of at least 32 characters, and serve over HTTPS so the cookie gets the `Secure` flag.

## Known limitations

- **LLM output is not deterministic.** The Gemini path has been run against the real API and every accepted claim must cite lines that exist, but the model can still miss issues or judge a control differently between runs. LLM findings always require human review.
- **GitHub OAuth tokens must not expire.** Only the access token is stored (encrypted); there is no refresh-token handling, so the OAuth App must have "Expire user access tokens" turned off.
- **OAuth callback in access logs.** The uvicorn access log masks `code`, `state` and similar query values (`AccessLogQueryFilter`).
- **DNS rebinding** between the URL check and git's own lookup is a residual SSRF risk. The host allow-list is the main control.
- **Redaction is pattern-based.** Some secrets may not be detected. See [REDACTION.md](REDACTION.md).
- **No token revocation.** JWTs are stateless. Logout removes the cookie, but a token copied elsewhere stays valid until it expires (8 hours by default).
- **Rate limiting** is fixed-window. Without Redis it is per process.
- **Client IP behind the proxy.** Limits and audit-log IPs use the client address the API sees (`request.client.host`).
  - nginx resolves the real client IP: it trusts `X-Forwarded-For` only from private or loopback hops, then forwards that IP to the API (`frontend/nginx.conf`).
  - The API runs `uvicorn --proxy-headers --forwarded-allow-ips '*'` (`backend/Dockerfile`), so it trusts `X-Forwarded-For` from any peer.
  - This is safe only while the API is reachable solely through nginx. In compose it is only `expose`d. If the API port is ever published directly, clients can spoof their IP and get around the per-IP limits.
- **Static analysis** produces false positives and false negatives. Organisational controls cannot be assessed from code.
- **The OSV and Gemini integrations send data to third parties** when enabled (package names and versions, and redacted code excerpts).

## Reporting a vulnerability

Please do not open a public issue for security problems. Use GitHub's private vulnerability reporting instead: on this repository, go to **Security → Advisories → Report a vulnerability** and open a private security advisory. Include:

- the affected component and version or commit
- steps to reproduce or a proof of concept
- the impact you observed

Do not include real secrets or personal data in the report.
