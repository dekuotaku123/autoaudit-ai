"""Scan stage implementations. Each returns normalised Issues (snippets filled later, after redaction is final)."""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from app.core.security import keyed_hash
from app.engine.types import CONFIDENCE_RANK, SEVERITY_RANK, Evidence, Issue, ScannerRun
from app.ingestion.inventory import FileEntry, Inventory
from app.redaction.patterns import PATTERNS, is_placeholder, validate_match
from app.scanners import external
from app.scanners.catalog import (
    ALL_RULES, BANDIT_LOW_VALUE, BANDIT_NOISY_IN_TESTS, BANDIT_TAGS, GITLEAKS_CRITICAL, REPO_RULES, SECRET_RULES,
)
from app.scanners.dependencies import collect_dependencies, is_manifest, query_osv
from app.scanners.evidence import find_evidence
from app.scanners.iac import (
    IAC_RULES, is_compose, is_dockerfile, scan_compose, scan_dockerfile, scan_iam_json, scan_kubernetes, scan_terraform,
)
from app.scanners.python_ast import analyse_python
from app.scanners.rules import LINE_RULES, Rule

TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|spec|specs|fixtures?|testdata|examples?)/|(_test\.\w+|\.test\.[jt]sx?|\.spec\.[jt]sx?|(^|/)test_[^/]+\.py)$")
SUPPRESS = re.compile(r"(?i)(#|//|/\*|<!--)\s*(nosec|autoaudit[:\-\s]ignore|nosemgrep)")
COMMENT_LINE = re.compile(r"^\s*(#|//|\*|/\*|--|;|<!--)")
WEB_FRAMEWORK = re.compile(r"(?m)^\s*(?:from\s+(flask|fastapi|django|starlette|bottle|tornado|aiohttp)\b|import\s+(flask|fastapi|django)\b)|require\(['\"](express|koa|fastify|@hapi/hapi)['\"]\)|from\s+['\"](express|koa|fastify)['\"]")


@dataclass
class ScanContext:
    root: str
    inventory: Inventory
    timeout_s: int = 300
    bandit: bool = True
    semgrep: bool = True
    gitleaks: bool = True
    osv: bool = True
    osv_url: str = "https://api.osv.dev/v1/querybatch"
    _text_cache: dict[str, str] = field(default_factory=dict)

    def text(self, path: str) -> str:
        if path not in self._text_cache:
            self._text_cache[path] = self.inventory.read_text(path)
        return self._text_cache[path]

    def files(self, include_sensitive: bool = True) -> list[FileEntry]:
        return [f for f in self.inventory.analysable() if include_sensitive or not f.sensitive]


def is_test_path(path: str) -> bool:
    return bool(TEST_PATH.search(path))


def issue_from_rule(rule: Rule, source: str, path: str | None, line: int | None, end: int | None = None,
                    note: str | None = None, severity: str | None = None, confidence: str | None = None,
                    extra: dict | None = None) -> Issue:
    desc = rule.description + (f" ({note})" if note else "")
    if rule.false_positive_notes:
        desc += f" Note: {rule.false_positive_notes}"
    return Issue(
        rule_id=rule.id, source=source, title=rule.title, description=desc,
        severity=severity or rule.severity, confidence=confidence or rule.confidence,
        file_path=path, start_line=line, end_line=end or line, tags=list(rule.tags), cwe=rule.cwe,
        remediation=rule.remediation, impact=rule.impact, references=list(rule.references), extra=extra or {},
    )


def _downgrade(conf: str) -> str:
    return {"high": "medium", "medium": "low", "low": "low"}[conf]


def apply_context(issue: Issue, ctx: ScanContext) -> Issue:
    """Inline suppressions and test-code confidence adjustment (issues remain visible)."""
    if issue.file_path and issue.start_line:
        try:
            lines = ctx.text(issue.file_path).splitlines()
            if issue.start_line <= len(lines):
                issue.extra["line_key"] = keyed_hash(" ".join(lines[issue.start_line - 1].split()), "fingerprint", 16)
            window = lines[max(0, issue.start_line - 2): issue.start_line]
            if any(SUPPRESS.search(l) for l in window):
                issue.suppressed = True
                issue.suppression_reason = "inline suppression comment in repository (still reported for review)"
        except (OSError, ValueError):
            pass
    if issue.file_path and is_test_path(issue.file_path):
        issue.confidence = _downgrade(issue.confidence)
        if "test_code" not in issue.tags:
            issue.tags.append("test_code")
    return issue


# ---------------------------------------------------------------------------
# secrets
# ---------------------------------------------------------------------------
@dataclass
class SecretScanResult:
    issues: list[Issue]
    known_secrets: list[str]
    runs: list[ScannerRun]


def scan_secrets(ctx: ScanContext) -> SecretScanResult:
    start = time.monotonic()
    issues: list[Issue] = []
    known: list[str] = []
    for f in ctx.files(include_sensitive=True):
        if f.generated and not f.sensitive:
            continue
        text = ctx.text(f.path)
        if f.sensitive:
            issues.append(issue_from_rule(SECRET_RULES["AA-SEC-011"], "custom", f.path, 1, 1, note=PurePosixPath(f.path).name))
        for p in PATTERNS:
            if p.keywords and not any(k in text for k in p.keywords):
                continue
            for m in p.regex.finditer(text):
                value = m.group(p.value_group)
                if not value or not validate_match(p, value):
                    continue
                if p.category == "secret":
                    known.append(value)
                if p.rule_id is None:
                    continue
                if p.id in {"secret_assignment", "secret_env_assignment"} and (is_placeholder(value) or len(set(value)) < 4):
                    continue
                if p.id == "payment_card" and not re.search(r"(?i)card|pan|cc_?num", text[max(0, m.start() - 60):m.start()]):
                    continue
                if p.id == "us_ssn":
                    continue  # reported by the contextual line rule AA-PII-001 to limit noise
                line = text.count("\n", 0, m.start()) + 1
                end = text.count("\n", 0, m.end()) + 1
                rule = SECRET_RULES.get(p.rule_id)
                if rule is None:
                    continue
                issues.append(apply_context(issue_from_rule(rule, "custom", f.path, line, end, note=p.name,
                                                            severity=p.severity if p.severity != "info" else None,
                                                            extra={"pattern": p.id}), ctx))
    runs = [ScannerRun("autoaudit-secrets", "completed", "builtin", len(issues), int((time.monotonic() - start) * 1000))]
    if ctx.gitleaks:
        gl = external.run_gitleaks(ctx.root, ctx.timeout_s)
        runs.append(gl.run)
        known.extend(gl.secrets)
        for item in gl.items:
            rid = str(item.get("RuleID", "generic"))
            path = external.relpath(item.get("File", ""), ctx.root)
            sev = "critical" if any(k in rid.lower() for k in GITLEAKS_CRITICAL) else "high"
            iss = issue_from_rule(SECRET_RULES["AA-SEC-020"], "gitleaks", path, int(item.get("StartLine") or 1),
                                  int(item.get("EndLine") or item.get("StartLine") or 1), note=f"gitleaks rule {rid}",
                                  severity=sev, extra={"gitleaks_rule": rid})
            iss.title = f"Secret detected by Gitleaks ({rid})"
            issues.append(apply_context(iss, ctx))
    else:
        runs.append(ScannerRun("gitleaks", "skipped", error="disabled by configuration"))
    return SecretScanResult(issues, known, runs)


# ---------------------------------------------------------------------------
# static application analysis
# ---------------------------------------------------------------------------
def _line_rule_applies(rule: Rule, f: FileEntry) -> bool:
    if rule.languages and f.language not in rule.languages:
        return False
    if rule.path_regex and not re.search(rule.path_regex, f.path):
        return False
    if f.generated or f.language in ("markdown", "text"):
        return False
    return True


def run_line_rules(ctx: ScanContext) -> list[Issue]:
    issues: list[Issue] = []
    for f in ctx.files(include_sensitive=False):
        applicable = [r for r in LINE_RULES if _line_rule_applies(r, f)]
        if not applicable:
            continue
        text = ctx.text(f.path)
        lines = text.splitlines()
        for rule in applicable:
            if rule.file_requires and not re.search(rule.file_requires, text):
                continue
            rx = rule.compiled()
            ex = re.compile(rule.exclude_pattern) if rule.exclude_pattern else None
            assert rx is not None
            for i, line in enumerate(lines, start=1):
                if len(line) > 2000:
                    continue
                if rule.skip_comments and COMMENT_LINE.match(line):
                    continue
                if rx.search(line) and not (ex and ex.search(line)):
                    issues.append(apply_context(issue_from_rule(rule, "custom", f.path, i, i), ctx))
    return issues


def run_python_ast(ctx: ScanContext) -> list[Issue]:
    issues = []
    for f in ctx.files(include_sensitive=False):
        if f.language != "python":
            continue
        for hit in analyse_python(ctx.text(f.path)):
            rule = ALL_RULES[hit.rule_id]
            issues.append(apply_context(issue_from_rule(rule, "custom-ast", f.path, hit.line, hit.end_line, note=hit.note), ctx))
    return issues


def _bandit_issue(item: dict, ctx: ScanContext) -> Issue | None:
    tid = item.get("test_id", "B000")
    path = external.relpath(item.get("filename", ""), ctx.root)
    if is_test_path(path) and tid in BANDIT_NOISY_IN_TESTS:
        return None
    sev = str(item.get("issue_severity", "LOW")).lower()
    conf = str(item.get("issue_confidence", "LOW")).lower()
    sev = sev if sev in SEVERITY_RANK else "low"
    if tid in BANDIT_LOW_VALUE or tid == "B101":
        sev = "info"
    cwe = item.get("issue_cwe") or {}
    line_range = item.get("line_range") or [item.get("line_number", 1)]
    return apply_context(Issue(
        rule_id=f"BANDIT-{tid}", source="bandit", title=f"{item.get('test_name', tid).replace('_', ' ').capitalize()} ({tid})",
        description=item.get("issue_text", ""), severity=sev, confidence=conf if conf in CONFIDENCE_RANK else "low",
        file_path=path, start_line=int(line_range[0]), end_line=int(line_range[-1]),
        tags=list(BANDIT_TAGS.get(tid, ("secure_development",))), cwe=f"CWE-{cwe['id']}" if cwe.get("id") else None,
        remediation=f"See Bandit guidance: {item.get('more_info', '')}".strip(), references=[item.get("more_info", "")],
    ), ctx)


def _semgrep_issue(item: dict, ctx: ScanContext) -> Issue:
    extra = item.get("extra") or {}
    meta = extra.get("metadata") or {}
    sev = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}.get(str(extra.get("severity", "INFO")).upper(), "low")
    conf = str(meta.get("confidence", "MEDIUM")).lower()
    cwe = meta.get("cwe")
    return apply_context(Issue(
        rule_id=f"SEMGREP-{str(item.get('check_id', 'rule')).split('.')[-1]}", source="semgrep",
        title=(str(extra.get("message", "")).split(";")[0].split(". ")[0].rstrip(".")[:100]
               or str(item.get("check_id", "semgrep")).split(".")[-1]),
        description=str(extra.get("message", "")), severity=sev, confidence=conf if conf in CONFIDENCE_RANK else "medium",
        file_path=external.relpath(item.get("path", ""), ctx.root),
        start_line=int((item.get("start") or {}).get("line", 1)), end_line=int((item.get("end") or {}).get("line", 1)),
        tags=list(meta.get("autoaudit_tags") or ["secure_development"]), cwe=cwe if isinstance(cwe, str) else None,
        remediation=str(extra.get("message", "")),
    ), ctx)


@dataclass
class StaticScanResult:
    issues: list[Issue]
    runs: list[ScannerRun]


def scan_static(ctx: ScanContext) -> StaticScanResult:
    start = time.monotonic()
    issues = run_line_rules(ctx) + run_python_ast(ctx)
    runs = [ScannerRun("autoaudit-rules", "completed", "builtin", len(issues), int((time.monotonic() - start) * 1000))]
    has_python = any(f.language == "python" for f in ctx.files())
    if ctx.bandit and has_python:
        b = external.run_bandit(ctx.root, ctx.timeout_s)
        runs.append(b.run)
        issues += [i for i in (_bandit_issue(it, ctx) for it in b.items) if i is not None]
    else:
        runs.append(ScannerRun("bandit", "skipped", error="no Python files" if ctx.bandit else "disabled by configuration"))
    if ctx.semgrep:
        s = external.run_semgrep(ctx.root, ctx.timeout_s)
        runs.append(s.run)
        issues += [_semgrep_issue(it, ctx) for it in s.items]
    else:
        runs.append(ScannerRun("semgrep", "skipped", error="disabled by configuration"))
    return StaticScanResult(issues, runs)


# ---------------------------------------------------------------------------
# infrastructure
# ---------------------------------------------------------------------------
def scan_infrastructure(ctx: ScanContext) -> StaticScanResult:
    start = time.monotonic()
    issues: list[Issue] = []
    for f in ctx.files(include_sensitive=False):
        path = f.path
        hits = []
        if is_dockerfile(path):
            hits = scan_dockerfile(ctx.text(path))
        elif is_compose(path):
            hits = scan_compose(ctx.text(path))
        elif f.language == "yaml" and not path.startswith(".github/"):
            text = ctx.text(path)
            if re.search(r"(?m)^kind:\s*\w+", text) and "apiVersion" in text:
                hits = scan_kubernetes(text)
        elif f.language in ("terraform", "hcl"):
            hits = scan_terraform(ctx.text(path))
        elif f.language == "json":
            hits = scan_iam_json(ctx.text(path))
        for h in hits:
            issues.append(apply_context(issue_from_rule(IAC_RULES[h.rule_id], "custom-iac", path, h.line, h.end_line, note=h.note), ctx))
    return StaticScanResult(issues, [ScannerRun("autoaudit-iac", "completed", "builtin", len(issues), int((time.monotonic() - start) * 1000))])


# ---------------------------------------------------------------------------
# dependencies
# ---------------------------------------------------------------------------
def scan_dependencies(ctx: ScanContext) -> tuple[StaticScanResult, dict]:
    start = time.monotonic()
    manifests = {f.path: ctx.text(f.path) for f in ctx.files(include_sensitive=False) if is_manifest(f.path)}
    rep = collect_dependencies(manifests)
    issues: list[Issue] = []
    # unpinned (per manifest, aggregated to one issue each)
    by_manifest: dict[str, list] = {}
    for d in rep.dependencies:
        if not d.pinned and not d.manifest.endswith("package-lock.json"):
            by_manifest.setdefault(d.manifest, []).append(d)
    lock_dirs = {str(PurePosixPath(p).parent) for p in rep.lockfiles}
    for manifest, deps in by_manifest.items():
        mdir = str(PurePosixPath(manifest).parent)
        if manifest.endswith("package.json") and mdir in lock_dirs:
            continue  # ranges resolved by a committed lockfile
        names = ", ".join(d.name for d in deps[:8]) + (" ..." if len(deps) > 8 else "")
        issues.append(apply_context(issue_from_rule(REPO_RULES["AA-DEP-001"], "dependency", manifest, deps[0].line, deps[-1].line,
                                                    note=f"{len(deps)} unpinned: {names}"), ctx))
    for m in rep.manifests:
        name = PurePosixPath(m).name.lower()
        mdir = str(PurePosixPath(m).parent)
        if name == "package.json" and mdir not in lock_dirs:
            issues.append(apply_context(issue_from_rule(REPO_RULES["AA-DEP-002"], "dependency", m, 1, 1, note="package.json without lockfile"), ctx))
    runs = []
    if ctx.osv:
        query_osv(rep, ctx.osv_url)
        runs.append(ScannerRun("osv", "completed" if rep.osv_status in ("completed", "no_pinned_dependencies") else "failed",
                               "api.osv.dev", len(rep.vulnerabilities), error=rep.osv_error, detail={"status": rep.osv_status}))
        # one finding per vulnerable package version, listing every advisory
        grouped: dict[tuple, list[dict]] = {}
        for v in rep.vulnerabilities:
            d = v["dependency"]
            grouped.setdefault((d.manifest, d.ecosystem, d.name, d.version), []).append(v)
        for (manifest, eco, name, version), vulns in grouped.items():
            d = vulns[0]["dependency"]
            worst = max((v["severity"] for v in vulns), key=lambda s: SEVERITY_RANK[s])
            ids = [v["id"] for v in vulns]
            fixed = sorted({f for v in vulns for f in v["fixed"]})
            aliases = sorted({a for v in vulns for a in v["aliases"]})
            iss = issue_from_rule(REPO_RULES["AA-DEP-003"], "osv", manifest, d.line, d.line, severity=worst,
                                  extra={"advisory": ",".join(ids), "advisory_group": f"{name}@{version}", "aliases": aliases[:20],
                                         "package": name, "version": version, "ecosystem": eco})
            iss.title = f"{name}@{version}: {len(vulns)} known vulnerabilit{'y' if len(vulns) == 1 else 'ies'}"
            details = "; ".join(f"{v['id']} ({v['severity']}): {v['summary'][:140]}" for v in sorted(vulns, key=lambda v: -SEVERITY_RANK[v['severity']])[:8])
            iss.description = (f"{name} {version} ({eco}) is affected by {len(vulns)} published advisor{'y' if len(vulns) == 1 else 'ies'}: {details}"
                               + (" …" if len(vulns) > 8 else "") + ".")
            iss.remediation = (f"Upgrade {name} to a version that fixes all listed advisories"
                               + (f" (fixed versions listed by OSV: {', '.join(fixed[:6])})" if fixed else " (no fixed version listed by OSV)")
                               + ". Re-run the audit to confirm.")
            iss.references = [f"https://osv.dev/vulnerability/{i}" for i in ids[:10]]
            issues.append(iss)
    else:
        runs.append(ScannerRun("osv", "skipped", error="disabled by configuration"))
    runs.insert(0, ScannerRun("autoaudit-deps", "completed", "builtin", len(issues), int((time.monotonic() - start) * 1000),
                              detail={"dependencies": len(rep.dependencies), "manifests": len(rep.manifests)}))
    meta = {
        "dependency_count": len(rep.dependencies),
        "manifests": rep.manifests,
        "lockfiles": rep.lockfiles,
        "ecosystems": sorted({d.ecosystem for d in rep.dependencies}),
        "osv_status": rep.osv_status,
        "dependencies": [{"name": d.name, "version": d.version, "spec": d.spec, "ecosystem": d.ecosystem, "manifest": d.manifest,
                          "pinned": d.pinned, "dev": d.dev} for d in rep.dependencies[:500]],
    }
    return StaticScanResult(issues, runs), meta


# ---------------------------------------------------------------------------
# positive evidence + repository-level heuristics
# ---------------------------------------------------------------------------
def collect_evidence(ctx: ScanContext) -> list[Evidence]:
    out: list[Evidence] = []
    for f in ctx.files(include_sensitive=False):
        if f.generated and not re.search(r"(package-lock\.json|yarn\.lock|poetry\.lock|go\.sum|Pipfile\.lock|pnpm-lock\.yaml|uv\.lock)$", f.path):
            continue
        text = ctx.text(f.path) if f.size < 400_000 else ""
        for hit in find_evidence(f.path, text):
            out.append(Evidence(hit.rule.id, hit.rule.tag, hit.rule.title, f.path, hit.line, hit.line, ""))
    return out


def repo_level_checks(ctx: ScanContext, evidence: list[Evidence]) -> list[Issue]:
    issues: list[Issue] = []
    tags = {e.tag for e in evidence}
    web_file, web_line = None, None
    for f in ctx.files(include_sensitive=False):
        if f.language not in ("python", "javascript", "typescript") or is_test_path(f.path) or f.generated:
            continue
        m = WEB_FRAMEWORK.search(ctx.text(f.path))
        if m:
            web_file, web_line = f.path, ctx.text(f.path).count("\n", 0, m.start()) + 1
            break
    if web_file:
        if "security_headers" not in tags:
            issues.append(apply_context(issue_from_rule(REPO_RULES["AA-APP-014"], "custom-repo", web_file, web_line, web_line), ctx))
        if "logging" not in tags and "audit_logging" not in tags:
            issues.append(apply_context(issue_from_rule(REPO_RULES["AA-APP-016"], "custom-repo", web_file, web_line, web_line), ctx))
    return issues
