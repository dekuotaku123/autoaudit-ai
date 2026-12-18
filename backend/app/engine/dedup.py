"""Finding de-duplication and evidence finalisation."""
from __future__ import annotations

from app.engine.types import CONFIDENCE_RANK, SEVERITY_RANK, Issue
from app.ingestion.inventory import Inventory
from app.redaction.engine import Redactor, contains_unredacted_secret

# Issues in these tag families describe the same weakness when they hit the same lines.
FAMILIES = ["secrets", "injection", "deserialization", "cryptography", "transport_security", "debug", "error_handling",
            "authentication", "access_control", "logging", "container_security", "kubernetes", "dependency", "iam",
            "cloud_storage", "network_security", "encryption_at_rest", "security_headers", "session_management", "ci_cd", "pii"]


def _families(issue: Issue) -> set[str]:
    fams = {t for t in issue.tags if t in FAMILIES}
    return fams or {issue.tags[0] if issue.tags else issue.rule_id}


def _better(a: Issue, b: Issue) -> Issue:
    ka = (SEVERITY_RANK[a.severity], CONFIDENCE_RANK[a.confidence], a.source.startswith("custom"))
    kb = (SEVERITY_RANK[b.severity], CONFIDENCE_RANK[b.confidence], b.source.startswith("custom"))
    return a if ka >= kb else b


def _merge(keep: Issue, other: Issue) -> Issue:
    for s in other.sources:
        if s not in keep.sources:
            keep.sources.append(s)
    for rid in [other.rule_id, *other.related_rule_ids]:
        if rid != keep.rule_id and rid not in keep.related_rule_ids:
            keep.related_rule_ids.append(rid)
    for t in other.tags:
        if t not in keep.tags:
            keep.tags.append(t)
    keep.cwe = keep.cwe or other.cwe
    keep.suppressed = keep.suppressed and other.suppressed
    if len(set(keep.sources)) >= 2 and keep.confidence != "high":
        keep.confidence = "high"  # independent tools agree
    return keep


def deduplicate(issues: list[Issue]) -> list[Issue]:
    """Merge issues that flag the same weakness at the same location.

    Two issues are duplicates when they point at the same file and start line and share at least one
    weakness-family tag (e.g. both 'injection'). Issues without a line are merged only on identical rule+title.
    Distinct advisories (OSV) never merge because they carry different advisory ids.
    """
    out: list[Issue] = []
    by_loc: dict[tuple, list[int]] = {}
    for issue in issues:
        if issue.file_path and issue.start_line:
            loc = (issue.file_path, issue.start_line, issue.extra.get("advisory_group", ""))
        else:
            loc = (issue.file_path, issue.rule_id, issue.title)
        merged = False
        for idx in by_loc.get(loc, []):
            cur = out[idx]
            if issue.file_path and issue.start_line and not (_families(cur) & _families(issue)):
                continue
            # different checks from the same scanner describe different weaknesses: keep both
            if cur.source == issue.source and cur.rule_id != issue.rule_id:
                continue
            keep = _better(cur, issue)
            other = issue if keep is cur else cur
            out[idx] = _merge(keep, other)
            merged = True
            break
        if not merged:
            by_loc.setdefault(loc, []).append(len(out))
            out.append(issue)
    return out


def fill_snippets(issues: list[Issue], inventory: Inventory, redactor: Redactor, context: int = 2, max_lines: int = 14) -> dict:
    """Attach redacted code evidence and validate file/line references. Returns validation stats."""
    stats = {"validated": 0, "invalid_reference": 0, "re_redacted": 0}
    files = inventory.by_path()
    cache: dict[str, list[str]] = {}
    for issue in issues:
        if not issue.file_path:
            continue
        entry = files.get(issue.file_path)
        if entry is None or not entry.analysable:
            issue.extra["reference_valid"] = False
            stats["invalid_reference"] += 1
            continue
        if issue.file_path not in cache:
            try:
                cache[issue.file_path] = inventory.read_text(issue.file_path).splitlines()
            except (OSError, ValueError):
                cache[issue.file_path] = []
        lines = cache[issue.file_path]
        start = issue.start_line or 1
        end = max(issue.end_line or start, start)
        if not lines or start > len(lines):
            issue.extra["reference_valid"] = False
            stats["invalid_reference"] += 1
            continue
        end = min(end, len(lines))
        issue.end_line = end
        lo = max(1, start - context)
        hi = min(len(lines), min(end, start + max_lines - 1) + context)
        snippet = "\n".join(f"{n:>5}| {lines[n - 1][:300]}" for n in range(lo, hi + 1))
        red = redactor.redact(snippet).text
        if contains_unredacted_secret(red):
            red = redactor.redact(red).text
            stats["re_redacted"] += 1
        issue.snippet = red
        issue.extra["reference_valid"] = True
        issue.extra["snippet_start_line"] = lo
        stats["validated"] += 1
    return stats
