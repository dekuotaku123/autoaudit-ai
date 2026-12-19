# Severity, confidence and prioritisation

This document explains how AutoAudit.AI rates findings, merges duplicates across scanners, and orders the remediation plan.

Code:

- `backend/app/engine/types.py`
- `backend/app/engine/dedup.py`
- `backend/app/scanners/runner.py`
- `backend/app/rag/validator.py`
- `backend/app/reporting/builder.py`

The priority score is an ordering heuristic. It is not a quantitative risk score, and no part of it says whether a system is compliant.

## Severity levels

| Severity | Rank (`SEVERITY_RANK`) |
|---|---|
| `critical` | 4 |
| `high` | 3 |
| `medium` | 2 |
| `low` | 1 |
| `info` | 0 |

Where severity comes from:

- **Built-in rules** (`backend/app/scanners/rules.py`, `catalog.py`, `python_ast.py`, `iac.py`, and the secret patterns in `backend/app/redaction/patterns.py`). Each rule declares its own severity and confidence.
- **Bandit.** Bandit's own severity and confidence are used. `B101` (assert) and the tests in `BANDIT_LOW_VALUE` are lowered to `info`.
- **Semgrep.** `ERROR` maps to `high`, `WARNING` to `medium`, and `INFO` to `low`. Confidence comes from the rule metadata and defaults to `medium`.
- **Gitleaks.** A finding is `critical` when the Gitleaks rule id contains `private-key`, `aws`, `stripe`, `gcp`, `github`, `gitlab` or `azure`. Otherwise it is `high`.
- **OSV (dependencies).** There is one finding per vulnerable package version. Its severity is the worst qualitative severity among its advisories (`CRITICAL`, `HIGH`, `MODERATE`/`MEDIUM`, `LOW`). If OSV supplies no rating, the severity is `medium`.
- **LLM findings.** These are capped. `critical` becomes `high`, and findings of kind `implementation_evidence` are always `info` (`validate_llm_output`).

`info` findings are shown, but they do not make a control `potentially_non_compliant`. Only findings that are not suppressed and are above `info` count as active for control status (`backend/app/compliance/mapping.py`).

## Confidence

| Confidence | Rank (`CONFIDENCE_RANK`) |
|---|---|
| `high` | 2 |
| `medium` | 1 |
| `low` | 0 |

Confidence says how likely a finding is to be a true positive. It starts at the value declared by the rule or scanner. These adjustments are then applied:

- **Test code.** In files under a test path, confidence drops one step (`high` to `medium`, `medium` to `low`) and the finding is tagged `test_code` (`apply_context` in `runner.py`).
- **Scanners agree.** When two or more independent sources are merged into one finding, confidence is raised to `high` (`_merge` in `dedup.py`).
- **LLM findings.** These are capped at `medium`.

## Inline suppressions

A finding is marked `suppressed` when a comment on the flagged line, or on the line above, matches `# nosec`, `// nosec`, `autoaudit:ignore`, `autoaudit-ignore` or `nosemgrep` (`SUPPRESS` in `runner.py`). Bandit is run with `--ignore-nosec`, so it still reports these. Suppressed findings:

- are still listed, with `suppression_reason` set
- are excluded from summary counts, control status and the remediation plan

## Deduplication and merging

`deduplicate()` in `backend/app/engine/dedup.py` merges findings that describe the same weakness in the same place:

1. **Location key.**
   - For a finding with a file and start line: `(file_path, start_line, advisory_group)`. `advisory_group` is `name@version` for OSV findings and empty otherwise.
   - For a finding without a line: `(file_path, rule_id, title)`.
2. **Same weakness family.** Two findings at the same line merge only if they share a weakness-family tag. The families are listed in `FAMILIES`, for example `secrets`, `injection`, `cryptography`, `transport_security`, `authentication`, `access_control`, `container_security` and `dependency`. If a finding has none of these tags, its first tag (or its rule id) is used as its family.
3. **Same scanner, different rule → kept apart.** Two different rules from the same scanner are treated as different weaknesses.
4. **Which finding survives.** The finding with the higher severity is kept. Ties go to higher confidence, then to a built-in (`custom`) rule. The other finding's sources, rule id (into `related_rule_ids`) and tags are merged into the survivor. The merged finding is suppressed only if both were suppressed.
5. **Confidence.** If the merged finding now has two or more distinct sources, its confidence becomes `high`.

There is a second step after LLM analysis (`stage_validation` in `pipeline.py`). A verified LLM weakness whose cited lines include a deterministic finding's start line is folded into that finding instead of being listed separately. The deterministic finding is marked `llm_corroborated`.

### Fingerprints

Each finding has a fingerprint, which is used to compare audits and to map findings to controls.

- **Deterministic findings** (`Issue.fingerprint`): the fingerprint is `sha256(rule_id | file_path | anchor | advisory)`, truncated to 32 hex characters. The `anchor` is a keyed hash of the flagged line's content with whitespace normalised (`line_key` in `apply_context`), so a finding keeps its fingerprint when unrelated edits shift its line number. If the line cannot be read, the anchor is the start line number.
- **LLM findings:** `sha256("llm" | control_id | lower-case title | cited file | cited start line)`, truncated to 32 hex characters.

Because `line_key` uses a key derived from `SECRET_KEY`, rotating the key changes fingerprints. A comparison across a key rotation will then show findings as new or resolved.

## Validation status

Each finding in a report has a `validation_status`:

| Value | Meaning |
|---|---|
| `deterministic` | Produced by a rule or scanner. The file and line were checked to exist in the snapshot, and the redacted snippet was read from them. |
| `invalid_reference` | Produced by a rule or scanner, but the referenced file is missing or not analysable, or the line is beyond the end of the file. |
| `verified_citation` | LLM finding whose evidence id, file path, line range and verbatim quote were all verified against the evidence the model was given (`verify_finding` in `backend/app/rag/validator.py`). |
| `rejected_unsupported` | LLM finding whose citation could not be verified. It is kept for transparency, marked suppressed, and shows the rejection reason. |

## Finding status

| Value | When |
|---|---|
| `potentially_non_compliant` | Deterministic finding with severity above `info`, or an LLM finding of kind `weakness` |
| `informational` | Deterministic finding with severity `info` |
| `evidence_of_implementation` | LLM finding of kind `implementation_evidence` |

Triage state is separate and set by users: `open`, `acknowledged`, `in_progress`, `resolved`, `false_positive`, `accepted_risk`, `suppressed`.

## `requires_human_review`

Set in `build_findings` (`backend/app/reporting/builder.py`):

- **LLM findings: always `true`.** This holds even when the citation is verified.
- **Deterministic findings: `true` when confidence is `low`.** For example, a medium-confidence rule match in test code ends up at low confidence.

The executive summary counts active (not suppressed) findings that need human review.

## Priority score and tiers

Computed by `priority_of()` in `backend/app/reporting/builder.py`:

```
priority = 100 × severity_rank
         +  10 × confidence_rank
         +   5 if the finding has an exposure tag (secrets, network_security, cloud_storage, transport_security, iam)
         +   5 if a known advisory/CVE is attached (OSV findings)
         +   3 if two or more distinct sources reported it
```

Example: a `high`/`high` hard-coded secret found by both the built-in scanner and Gitleaks scores 300 + 20 + 5 + 3 = 328. An OSV finding with `medium` severity (the rule declares `high` confidence) scores 200 + 20 + 5 = 225.

Tiers depend only on severity and confidence:

| Tier | Rule |
|---|---|
| `fix_now` | `critical`, or `high` with `medium`/`high` confidence |
| `plan` | other `high` (low confidence) and all `medium` |
| `backlog` | `low` and `info` |

The remediation plan in the report and the PDF lists active findings in each tier, sorted by descending score. Suppressed and rejected findings are excluded. The PDF prints the same model description that `PRIORITY_MODEL` in `builder.py` defines. The findings API can sort by priority (`sort=priority`).

The weights are a fixed heuristic. They do not take into account reachability, data sensitivity, deployment exposure or compensating controls. Engineers should re-rank findings using context the tool cannot see.
