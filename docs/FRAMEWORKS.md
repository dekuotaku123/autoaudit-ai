# Compliance frameworks

AutoAudit.AI maps repository findings to controls from three frameworks. The control catalogues are plain YAML files in `compliance_controls/`, loaded by `backend/app/compliance/controls.py`. Mapping and status assignment are in `backend/app/compliance/mapping.py`.

**Read this first:** AutoAudit.AI is a compliance-assistance tool. It finds potential gaps and supporting evidence in one repository snapshot. It does not certify compliance, it is not an audit opinion, and an absence of findings is not evidence that a control is satisfied.

## The catalogues

| File | Framework id | Controls | automatic | partial | requires_human_evidence | not_assessable |
|---|---|---|---|---|---|---|
| `compliance_controls/soc2.yaml` | `soc2` | 61 | 1 | 18 | 41 | 1 |
| `compliance_controls/hipaa.yaml` | `hipaa` | 46 | 1 | 17 | 17 | 11 |
| `compliance_controls/iso27001.yaml` | `iso27001` | 93 | 5 | 31 | 32 | 25 |

These counts come from loading the files with `load_frameworks()`.

- **SOC 2:** AICPA Trust Services Criteria (2017, points of focus revised 2022). The refs run from CC1.1 to P8.1.
- **HIPAA:** HIPAA Security Rule, 45 CFR Part 164 Subpart C (§§164.308, 164.310, 164.312, 164.314, 164.316). In the `category`, "R" marks a required implementation specification and "A" an addressable one.
- **ISO 27001:** ISO/IEC 27001:2022 Annex A, A.5.1 to A.8.34.

Most controls are organisational, physical or procedural, so they cannot be judged from source code. The catalogues mark this explicitly instead of guessing.

## YAML schema

```yaml
framework:
  id: soc2                     # used in control ids ("soc2:CC6.1") and in the API
  name: SOC 2
  full_name: AICPA Trust Services Criteria (SOC 2)   # optional, defaults to name
  version: "TSC 2017 (points of focus revised 2022)"
  source_url: https://...      # where the authoritative text is published
  attribution: >-              # shown in the UI and the reports
    ...
  disclaimer: >-               # framework-specific limits of repository analysis
    ...

controls:
  - ref: CC6.1                       # required, unique in the file
    category: "Security — Logical and Physical Access"
    title: Logical access security   # required
    description: "..."               # required (paraphrased summary)
    assessability: partial           # required, one of the four values below
    evidence_tags: [authentication, access_control, secrets]   # may be empty
    detection: "..."                 # optional, what the tool looks for
    file_types: [source, config, iac]  # optional
    objective: "..."                 # optional, defaults to description
    remediation: "..."               # optional, default per assessability
    limitations: "..."               # optional, default per assessability
```

What the loader (`_load_file` in `controls.py`) does:

- It rejects an `assessability` value that is not one of the four allowed values, and it rejects duplicate control ids.
- Each control id is `<framework id>:<ref>`.
- When `detection` is missing, the loader generates it. For `automatic` and `partial` controls with tags it reads "Maps findings and positive evidence tagged ...". Otherwise it reads "No automated detection; human evidence required."
- When `file_types` is missing, it is derived from the tags: `iac`, `container`, `ci`, `dependency_manifest`, or `source`, plus `config` when there are tags.
- When `remediation` or `limitations` is missing, the default text for the control's assessability is used (`DEFAULT_REMEDIATION`, `DEFAULT_LIMITATIONS`).

Controls are written as YAML flow mappings (`- {ref: ..., title: ..., ...}`). In a flow mapping, an unquoted value that contains a comma is cut off at the comma. **Quote any title or description that contains a comma.**

## Assessability

| Value | Meaning | How it is assessed |
|---|---|---|
| `automatic` | The repository can show the control's technical requirement directly | Findings and positive evidence are mapped through `evidence_tags` |
| `partial` | The repository gives some of the evidence; whether the control actually operates needs a human | Same mapping, and the rationale says human verification is needed |
| `requires_human_evidence` | Mainly organisational or procedural | Always `requires_human_verification`. Related repository artefacts are listed as supporting material |
| `not_assessable` | Physical, people or contractual controls | Always `not_assessable` |

## Evidence tags and mapping

Tags are the only link between scanner output and controls. There is no hidden or LLM-only mapping.

- Every deterministic rule and scanner result carries tags.
  - Built-in rules declare their tags in `backend/app/scanners/catalog.py` and `rules.py`.
  - Bandit tests map to tags through `BANDIT_TAGS`.
  - Semgrep rules carry `autoaudit_tags` metadata.
  - Examples of tags: `secrets`, `injection`, `cryptography`, `transport_security`, `logging`, `container_security`, `dependency`.
- Positive evidence detectors (`backend/app/scanners/evidence.py`) emit evidence items with a single tag. Examples are a password-hashing library (`authentication`), audit logging (`audit_logging`), TLS/HSTS configuration and CI configuration.
- `map_issues` maps each finding to **every** `automatic` or `partial` control in the selected frameworks whose `evidence_tags` share at least one tag with the finding. One finding can therefore map to several controls in several frameworks.
- Evidence items are attached to every control (of any assessability) whose `evidence_tags` include the evidence tag. At most 10 are listed per control.

Tags used across the three catalogues:

`access_control`, `audit_logging`, `authentication`, `authorization`, `availability`, `backup`, `change_management`, `ci_cd`, `cloud_storage`, `code_review`, `configuration`, `container_security`, `cryptography`, `data_protection`, `debug`, `dependency`, `deserialization`, `encryption_at_rest`, `error_handling`, `iam`, `incident_response`, `injection`, `input_validation`, `kubernetes`, `least_privilege`, `logging`, `monitoring`, `network_security`, `pii`, `rate_limiting`, `secrets`, `secure_development`, `security_headers`, `session_management`, `test_code`, `testing`, `transport_security`, `vulnerability_management`.

## Control statuses

There is no "compliant" status. `assess_controls` assigns one of four:

| Status | Assigned when |
|---|---|
| `potentially_non_compliant` | An `automatic` or `partial` control has at least one active mapped finding (not suppressed, severity above `info`) |
| `evidence_of_implementation` | An `automatic` or `partial` control has no active mapped findings, but positive evidence was detected. The rationale says that evidence suggests implementation but does not prove compliance. For `partial` controls it also says operating effectiveness needs human verification. |
| `requires_human_verification` | The control is `requires_human_evidence`; or it is `automatic`/`partial` with no findings and no evidence ("Absence of findings is not proof of compliance") |
| `not_assessable` | The control is `not_assessable` |

When Gemini analysis is enabled, the status can change only on the strength of citation-verified LLM findings (`_merge_llm` in `backend/app/engine/pipeline.py`):

- A verified weakness can raise a control to `potentially_non_compliant`.
- A verified piece of implementation evidence can move a control from `requires_human_verification` to `evidence_of_implementation`.

In both cases the assessment confidence is set to `low`, and the rationale says human verification is needed. If the model claims a status but none of its citations can be verified, the claim is not adopted.

## Coverage figures

`coverage_summary` in `mapping.py` produces two percentages for each framework. Their definitions are embedded in every report:

- **`automated_coverage_pct`**: the share of the framework's controls that are `automatic` or `partial`. This is a property of the catalogue, not of the repository.
- **`evidence_coverage_pct`**: the share of the framework's controls for which this audit found at least one mapped finding or positive evidence item.

**Evidence coverage is NOT a compliance percentage.** A control can count towards evidence coverage *because* it has findings against it. A high number means the repository gave the tool something to look at; it does not mean the controls are met.

## Attribution and licensing

The catalogues contain control identifiers and short summaries written for AutoAudit.AI. They do **not** reproduce official texts.

- **SOC 2:** Criterion identifiers follow the AICPA Trust Services Criteria. Titles and descriptions are original paraphrased summaries, not the AICPA text, and are not a substitute for the AICPA publication. Only a licensed CPA firm can issue a SOC 2 report, after examining controls over a period of time.
- **HIPAA:** The Security Rule is a U.S. federal regulation in the public domain. The descriptions are summaries written for this tool; the regulation text on eCFR is authoritative. Source-code analysis can only support a small part of the technical safeguards.
- **ISO/IEC 27001:** ISO/IEC 27001 and 27002 are copyrighted by ISO/IEC. The file contains only control numbers, abbreviated paraphrased titles and original one-line summaries, written so that findings can be mapped. The standard must be obtained from ISO or a national standards body. Certification requires an accredited certification body.

The `source_url`, `attribution` and `disclaimer` of each framework are stored with the catalogue. The frameworks API and the reports show them.

## Adding a framework

1. **Create the YAML file.** Add `compliance_controls/<id>.yaml` with a `framework:` block and a `controls:` list as described above.
   - Use a new, short, lower-case `id`.
   - Reuse existing `evidence_tags` so that current rules and evidence detectors map to the new controls. A new tag only matches something if a rule or evidence detector emits it.
   - Write your own summaries. Do not copy copyrighted control text.
   - Quote any value that contains a comma.
2. **Check that it loads.** Run this from `backend/`:
   ```
   python -c "from app.compliance.controls import load_frameworks; print({k: len(v.controls) for k, v in load_frameworks().items()})"
   ```
   It raises an error for an invalid `assessability` or a duplicate ref.
3. **Allow the id in the API.** Add it to `FrameworkId` in `backend/app/schemas/__init__.py`. Audit creation validates `frameworks` against this list. If you want a new audit to be able to select all frameworks at once, also raise `max_length=3` on `CreateAuditIn.frameworks`.
4. **Show it in the UI.** Add it to the framework list in `frontend/src/components/StartAuditDialog.tsx` and to `FRAMEWORK_NAMES` in `frontend/src/lib/utils.ts`.
5. **Seed the database.** Run `python -m app.scripts.seed_controls`. It upserts the framework and its controls from every YAML file and prints the number of controls per framework. It is idempotent and runs automatically when the API container starts (`backend/Dockerfile` `CMD`). It does not delete controls that were removed from a YAML file.
6. **Rebuild and restart.** The backend image copies `compliance_controls/` at build time, and the loader caches catalogues for the life of each process. Rebuild the image and restart both `api` and `worker`.
7. **Test it.** Add a test, for example in `backend/tests/unit/test_indexing_and_mapping.py`, that maps a known finding to one of the new controls.

The CLI (`python -m app.cli scan PATH --frameworks ...`) takes framework ids as a comma-separated list. It does not use the `FrameworkId` list.
