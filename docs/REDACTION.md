# Redaction

AutoAudit.AI reads repositories that often contain credentials and personal data. Before repository text is stored, embedded, logged, sent to an LLM, or returned in a report or API response, sensitive values in it are replaced with placeholders.

Code:

- `backend/app/redaction/patterns.py` (detectors)
- `backend/app/redaction/engine.py` (the `Redactor` class)
- `backend/app/core/logging.py` (log scrubbing)

## What is detected

### Secrets

All secret patterns are listed in `PATTERNS` in `patterns.py`. Only the capture group that holds the sensitive value is replaced. Variable names, URL schemes and hosts, and key names stay visible, because the compliance analysis needs them.

| Detector id | What it matches |
|---|---|
| `private_key` | `-----BEGIN ... PRIVATE KEY-----` blocks (the whole block) |
| `aws_access_key_id` | `AKIA` / `ASIA` / `ABIA` / `ACCA` + 16 characters |
| `aws_secret_access_key` | 40-character value assigned to an `aws...secret` / `aws...private` name |
| `github_token` | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_` tokens |
| `google_api_key` | `AIza` + 35 characters |
| `slack_token` | `xoxb-`, `xoxa-`, `xoxp-`, `xoxr-`, `xoxs-`, `xoxe-` tokens |
| `slack_webhook` | Path part of `https://hooks.slack.com/services/...` |
| `stripe_key` | `sk_live_` / `sk_test_` / `rk_live_` / `rk_test_` keys |
| `llm_api_key` | `sk-...`, `sk-proj-...`, `sk-ant-...` keys |
| `sendgrid_key` | `SG.<22>.<43>` keys |
| `npm_token` | `npm_` + 36 characters |
| `azure_storage_key` | Value of `AccountKey=` |
| `jwt` | Three-part `eyJ...` tokens |
| `url_credentials` | Password in `scheme://user:password@host` (obvious placeholders and `$VAR` values are skipped) |
| `secret_assignment` | Quoted value assigned to a sensitive name such as `password`, `api_key`, `client_secret` or `token` |
| `secret_env_assignment` | Unquoted value of an env/config line whose key contains `PASSWORD`, `SECRET`, `TOKEN`, `API_KEY`, `PRIVATE_KEY`, `ACCESS_KEY` or `CLIENT_SECRET` |

Two more sources of values are redacted:

- **Known secrets.** If Gitleaks runs, the exact values it reports are added to the redactor as known secrets (`stage_secret_scan` in `backend/app/engine/pipeline.py`). The same is true of every value matched by a secret pattern during the secret scan. Each occurrence of a known value, at least 4 characters long, is redacted anywhere it appears, even where no pattern would match. The raw Gitleaks `Secret` and `Match` fields are removed from its results straight after parsing, so they cannot be persisted (`backend/app/scanners/external.py`). The values are kept in memory only.
- **Custom rules.** The `Redactor` class accepts extra regular-expression rules (`RedactionRule`). Their placeholder type is `custom_<name>`. No setting currently exposes this; it is available only to code that uses the class directly.

### Personal information (PII)

| Detector id | What it matches | Extra validation |
|---|---|---|
| `email` | Email addresses | Values ending in image extensions (`.png`, `.jpg`, `.svg`, `.gif`, `.webp`) are skipped |
| `us_ssn` | `NNN-NN-NNNN`, excluding invalid prefixes (`000`, `666`, `9xx`) and all-zero groups | none |
| `payment_card` | 13 to 19 digit sequences, which may contain spaces or dashes | Must pass the Luhn check and must not be one repeated digit |

PII redaction is on by default (`Redactor(include_pii=True)`). The audit pipeline uses the default.

## Placeholder format

```
[REDACTED:<type>:<id>]
```

- `<type>` is one of:
  - a detector id from the tables above
  - `known_secret` (a value found by Gitleaks or the secret scan)
  - `custom_<name>`
- `<id>` is the first **10 hex characters of an HMAC-SHA256** of the original value. It is computed by `keyed_hash` in `backend/app/core/security.py`. The HMAC key is not `SECRET_KEY` itself but `HMAC-SHA256(SECRET_KEY, "redaction")`.

Example (the id is illustrative): `password = "[REDACTED:secret_assignment:3f9a0c1b2d]"`.

What this gives you:

- **Stable.** The same value always gets the same id within a deployment, so "the same key appears in three files" can still be seen. This is tested by `test_placeholders_are_stable_and_distinct`.
- **Distinct.** Different values get different ids.
- **Not reversible, and keyed.** Without `SECRET_KEY`, a short or guessable value cannot be confirmed by hashing candidates. Rotating `SECRET_KEY` changes every id.

The log scrubber uses a shorter form, `[REDACTED:<detector id>]`, with no id (see below).

## Precedence and overlaps

`Redactor.redact` does the following:

1. It collects every match: pattern matches, known-secret occurrences and custom-rule matches. Values that already start with `[REDACTED` are skipped, so redacting twice is safe.
2. **Secret spans beat PII spans.** A PII match (`email`, `us_ssn`, `payment_card`) that overlaps any non-PII span is dropped. Non-PII spans are secret patterns, known secrets and custom rules. For example, in `postgresql://admin:pw@db.example.net` the password is redacted as `url_credentials`, and the URL is not also matched as an email.
3. The remaining overlapping spans are merged: earliest start first, then the longest span. A merged span keeps the type of the first span, and the union of the spans is redacted.

## Where redaction is applied

| Data | Where | Code |
|---|---|---|
| Indexed chunks (stored in pgvector and sent to the embedding model) | Each chunk is redacted before it leaves the chunker. Only `content_redacted` is stored. | `chunk_file` in `backend/app/indexing/chunker.py`; `IndexedChunk.content_redacted` in `backend/app/models` |
| LLM prompts | Prompts are built only from redacted chunks. As a last check, `GeminiClient.generate_json` scans the prompt for known secrets and secret patterns, and raises `UnsafePromptError` without sending if any are found. | `backend/app/rag/prompts.py`, `backend/app/rag/llm.py` |
| Finding evidence snippets (reports, API, database) | Snippets are read from the file, redacted, checked with `contains_unredacted_secret`, and redacted again if needed. | `fill_snippets` in `backend/app/engine/dedup.py` |
| LLM finding snippets | Copied from the redacted evidence block the model cited. | `validate_llm_output` in `backend/app/rag/validator.py` |
| Application logs | Every log record passes through `SecretScrubFilter`, which applies all secret patterns (not PII). | `backend/app/core/logging.py`, `scrub_text` in `patterns.py` |

Other measures:

- **Sensitive files.** Files such as `.env`, `.env.*`, `*.pem`, `*.key`, `id_rsa`, `.npmrc`, `credentials.json` and `*.tfstate` are scanned for secrets so they can be reported. They are never indexed or embedded. `.env.example`, `.env.sample`, `.env.template` and `.env.dist` are allowed (`SENSITIVE_GLOBS` in `backend/app/ingestion/inventory.py`).
- **Workspace cleanup.** Extracted source is deleted after each audit unless `RETAIN_WORKSPACES` is set (`backend/app/services/audit_runner.py`).

Raw repository files are never stored in the database. Only file metadata, redacted chunks and redacted snippets are stored.

## Tests that prove no sample secret leaks

The sample repository `sample_repositories/vulnerable-clinic-app` contains dummy credentials. They are listed in `SAMPLE_SECRETS` in `backend/tests/conftest.py`.

| Test | What it checks |
|---|---|
| `backend/tests/unit/test_redaction.py::test_each_known_secret_type_is_redacted` | Each detector redacts its sample value |
| `test_redaction.py::test_private_key_block_redacted_entirely` | Whole private-key block is removed |
| `test_redaction.py::test_structure_is_preserved` | Variable names and structure stay visible |
| `test_redaction.py::test_known_secrets_from_gitleaks_are_redacted_even_without_pattern` | Known values are redacted with no pattern |
| `test_redaction.py::test_pii_redaction`, `test_non_secrets_untouched` | PII is redacted; ordinary code is not changed |
| `test_redaction.py::test_contains_unredacted_secret_detects_leak`, `test_log_scrubber` | Leak detector and log filter |
| `backend/tests/unit/test_llm_validation.py::test_gemini_client_blocks_unredacted_secrets_before_network` | A prompt with a secret is blocked before any request is made |
| `test_llm_validation.py::test_rag_pipeline_with_fake_llm` | The fake LLM asserts that every prompt it receives is free of secrets |
| `backend/tests/e2e/test_sample_repository.py::test_secrets_redacted_everywhere` | No sample secret appears in the full report or in any indexed chunk |
| `backend/tests/integration/test_api.py::test_no_secrets_in_api_responses_or_vector_store` | No sample secret appears in findings, report, controls or HTML report API responses, nor in the `indexed_chunks` and `findings` tables |

## What is not guaranteed

- **Detection is pattern-based.** A custom token with no known prefix, assigned to a name that does not look sensitive, will not be detected unless Gitleaks reports it.
- **Gitleaks is optional.** If it is disabled (`GITLEAKS_ENABLED=false`) or not installed, only the built-in patterns run.
- **Short values.** Known-secret matching ignores values shorter than 4 characters. The assignment patterns need at least 4 characters.
- **PII coverage is narrow.** Only email addresses, US SSNs and Luhn-valid card numbers are detected. Names, addresses, phone numbers, health data and national identifiers other than the US SSN are **not** redacted.
- **Over-redaction is possible.** Email addresses in code (for example in example data or `CODEOWNERS`) and digit strings that pass the Luhn check are redacted even when harmless.
- **Logs.** The log scrubber covers secret patterns only, not PII or known Gitleaks values. It applies to the log message and, separately, to formatted exception tracebacks (`JsonFormatter`).
- **Embeddings.** Embedding requests are built from redacted chunks. Each input also passes the outbound secret-pattern check; a match is scrubbed and logged before sending (`_outbound_safe` in `backend/app/indexing/embeddings.py`). Known Gitleaks values are not re-checked there.
- **Metadata is not redacted.** File paths and symbol names are stored and shown as they are.

Treat redaction as a strong safety net, not a guarantee. Do not upload repositories whose contents you are not allowed to process.
