# AutoAudit.AI GitHub Action

Scans a repository for SOC 2, HIPAA and ISO 27001 evidence gaps and security findings. It reports the results in the job summary and as outputs, and uploads them as an artifact (JSON, HTML, Markdown and, optionally, PDF).

> AutoAudit.AI is a **compliance-assistance** tool. A passing scan does not mean the repository is compliant. Organizational controls such as policies, training and vendor management can't be assessed from code.

## Usage

Reusable workflow (simplest):

```yaml
jobs:
  autoaudit:
    uses: dekuotaku123/autoaudit-ai/.github/workflows/autoaudit-reusable.yml@main
    permissions:
      contents: read
    with:
      fail-on: high
```

Composite action inside your own job:

```yaml
steps:
  - uses: actions/checkout@v4
    with: { path: src, persist-credentials: false }
  - id: audit
    uses: dekuotaku123/autoaudit-ai/github-actions/autoaudit@main
    with:
      path: src
      fail-on: high
```

Check the code out into a subfolder, as above. If you check it out into the workspace root, the report directory also lands inside the scanned path on a rerun.

A complete example is in [`examples/autoaudit.yml`](examples/autoaudit.yml). For reproducible scans, pin `@<commit-sha>` instead of `@main`.

## Inputs

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | Directory to scan, relative to the workspace. Absolute paths and `..` are rejected. |
| `frameworks` | `soc2,hipaa,iso27001` | Frameworks to map findings to. |
| `fail-on` | `none` | Fail the step when findings at or above this severity exist. **By default the scan never fails the build.** |
| `warn-on` | `medium` | Emit a warning annotation at or above this severity. |
| `out-dir` | `autoaudit-report` | Report directory, relative to the workspace. |
| `pdf` | `false` | Also render a PDF report. |
| `osv` | `true` | Look up dependency advisories on OSV.dev. |
| `gemini-api-key` | empty | Optional. Enables LLM analysis (see *Data leaving the runner*). |
| `image` | empty | Prebuilt backend image. When empty, the image is built from the action source, which takes several minutes. |
| `upload-artifact` / `artifact-name` | `true` / `autoaudit-report` | Upload the report directory as an artifact. |

Outputs: `outcome` (`pass`/`warn`/`fail`), `total`, `critical`, `high`, `medium`, `report-dir`.

The step exits with code 1 when `outcome` is `fail`, and with code 3 if the scan itself failed.

## Permissions and tokens

| What | Needs |
|---|---|
| Scanning (checkout + action) | `contents: read`. The action itself never uses `GITHUB_TOKEN`. |
| Artifact upload | Nothing beyond the default job token. |
| PR comment (reusable workflow, `comment-on-pr: true`) | `pull-requests: write`, using the job's `GITHUB_TOKEN` only. |
| Scanning a private repository from another repository | A fine-grained PAT with **Contents: read-only** on that repository, passed to `actions/checkout` as `token`. No other scopes. |

Never give the job `contents: write`, `id-token: write` or a classic PAT with the `repo` scope. Use `persist-credentials: false` on checkout so that no token is left in `.git/config` inside the scanned directory.

Pull requests from forks don't receive secrets. In that case the scan runs in deterministic mode, which is expected. Don't switch to `pull_request_target` to work around this: that trigger runs with secrets available on untrusted code.

## Data leaving the runner

- **Default (no Gemini key):** the scan is deterministic and nothing leaves the runner except OSV.dev queries, which carry package names and versions only. Set `osv: false` to disable those too.
- **With `gemini-api-key`:** short code excerpts are sent to the Gemini API, after secrets and PII have been redacted. Only enable this if your policy allows it.

## Security model

- The scanned repository is mounted **read-only** into the container, and its code is never executed. Semgrep, Bandit, Gitleaks and the custom rules analyze files statically.
- The container runs as the runner's uid, not as root.
- Secrets that the scan finds are redacted before they reach any report, log or summary. The repository's CI checks that the sample repository's planted dummy secrets never appear in the report files.
