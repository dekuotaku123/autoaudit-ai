"""Canonical report model (plain dicts) shared by the API, exports and the CLI."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from app import __version__
from app.compliance.controls import load_frameworks
from app.compliance.mapping import coverage_summary
from app.engine.types import CONFIDENCE_RANK, SEVERITY_ORDER, SEVERITY_RANK

if TYPE_CHECKING:
    from app.engine.pipeline import AuditContext

REPORT_SCHEMA_VERSION = "1.0"

DISCLAIMER = (
    "AutoAudit.AI is a compliance-assistance tool. This report identifies potential gaps and supporting evidence found in a "
    "single repository snapshot using deterministic scanners and (optionally) LLM-assisted analysis. It is not an audit "
    "opinion and does not certify compliance with SOC 2, HIPAA or ISO/IEC 27001. Organisational, physical, administrative "
    "and operational controls, runtime configuration and deployed infrastructure are outside its view. The absence of a "
    "finding is not evidence that a control is satisfied."
)

LIMITATIONS = [
    "Only the files in this repository snapshot were analysed; deployed configuration, cloud accounts and runtime behaviour were not observed.",
    "Static analysis produces false positives and false negatives; every finding should be triaged by an engineer.",
    "Secret detection is pattern- and entropy-based and cannot guarantee that all secrets were found.",
    "Controls marked 'requires human verification' or 'not assessable' need evidence from people, processes and systems outside the codebase.",
    "LLM-assisted findings are accepted only when their citations are verified against the repository and are always flagged for human review.",
]

PRIORITY_MODEL = {
    "description": "Ordering heuristic, not a quantitative risk score. priority = 100*severity_rank + 10*confidence_rank "
                   "+ 5 if exposure-related (secrets, network, public storage, transport) + 5 if a known advisory/CVE exists "
                   "+ 3 if confirmed by two or more independent scanners. Suppressed findings are excluded.",
    "severity_rank": SEVERITY_RANK,
    "confidence_rank": CONFIDENCE_RANK,
    "tiers": {
        "fix_now": "critical findings, or high findings with medium/high confidence",
        "plan": "remaining high findings and medium findings",
        "backlog": "low and informational findings",
    },
}
_EXPOSURE_TAGS = {"secrets", "network_security", "cloud_storage", "transport_security", "iam"}


def priority_of(f: dict) -> tuple[int, str]:
    score = 100 * SEVERITY_RANK[f["severity"]] + 10 * CONFIDENCE_RANK[f["confidence"]]
    if _EXPOSURE_TAGS.intersection(f.get("tags") or []):
        score += 5
    if (f.get("extra") or {}).get("advisory"):
        score += 5
    if len(set(f.get("sources") or [])) >= 2:
        score += 3
    sev, conf = f["severity"], f["confidence"]
    if sev == "critical" or (sev == "high" and conf in ("high", "medium")):
        tier = "fix_now"
    elif sev in ("high", "medium"):
        tier = "plan"
    else:
        tier = "backlog"
    return score, tier


def _control_refs(cids: list[str], controls_by_id: dict) -> list[dict]:
    out = []
    for cid in cids:
        c = controls_by_id.get(cid)
        if c:
            out.append({"control_id": cid, "framework": c.framework, "ref": c.ref, "title": c.title})
    return out


def build_findings(ctx: "AuditContext") -> list[dict]:
    controls_by_id = {c.id: c for c in ctx.controls}
    findings: list[dict] = []
    for issue in ctx.issues:
        cids = ctx.mapping.get(issue.fingerprint, [])
        sources = sorted(set(issue.sources))
        reasoning = (f"Deterministic match by {', '.join(sources)} (rule {issue.rule_id}"
                     + (f"; related: {', '.join(issue.related_rule_ids)}" if issue.related_rule_ids else "") + "). "
                     + ("Independent scanners agree. " if len(sources) >= 2 else "")
                     + ("Corroborated by LLM review of the same lines. " if issue.extra.get("llm_corroborated") else "")
                     + ("Located in test code; confidence reduced. " if "test_code" in issue.tags else ""))
        findings.append({
            "fingerprint": issue.fingerprint, "origin": "deterministic", "source": issue.source, "sources": sources,
            "rule_id": issue.rule_id, "related_rule_ids": issue.related_rule_ids, "title": issue.title,
            "description": issue.description, "severity": issue.severity, "confidence": issue.confidence,
            "status": "potentially_non_compliant" if SEVERITY_RANK[issue.severity] > 0 else "informational",
            "validation_status": "deterministic" if issue.extra.get("reference_valid", True) else "invalid_reference",
            "file_path": issue.file_path, "start_line": issue.start_line, "end_line": issue.end_line,
            "evidence_snippet": issue.snippet, "snippet_start_line": issue.extra.get("snippet_start_line"),
            "reasoning": reasoning.strip(), "impact": issue.impact, "remediation": issue.remediation, "cwe": issue.cwe,
            "tags": issue.tags, "references": [r for r in issue.references if r], "suppressed": issue.suppressed,
            "suppression_reason": issue.suppression_reason, "controls": _control_refs(cids, controls_by_id),
            "requires_human_review": issue.confidence == "low",
            "extra": {k: v for k, v in issue.extra.items() if k in ("advisory", "aliases", "package", "version", "gitleaks_rule", "llm_corroborated", "pattern")},
        })
    # The LLM is asked per control, so one issue can come back under several controls: merge those that share
    # title + cited location into a single finding mapped to all of them (highest severity wins; the fingerprint is
    # that of the lowest control id, so it is stable across audits).
    groups: dict[tuple, list] = {}
    for lf in ctx.llm_findings:
        c = lf.citations[0] if lf.citations else None
        key = (lf.title.strip().lower(), c.file_path if c else None, c.start_line if c else None, lf.validation_status)
        groups.setdefault(key, []).append(lf)
    for group in groups.values():
        group.sort(key=lambda f: f.control_id)
        lf = max(group, key=lambda f: SEVERITY_RANK[f.severity])
        control_ids = list(dict.fromkeys(f.control_id for f in group))
        c = lf.citations[0] if lf.citations else None
        findings.append({
            "fingerprint": group[0].fingerprint, "origin": "llm", "source": "gemini", "sources": ["gemini"], "rule_id": f"LLM:{lf.control_id}",
            "related_rule_ids": [], "title": lf.title, "description": lf.description, "severity": lf.severity,
            "confidence": lf.confidence, "status": lf.status, "validation_status": lf.validation_status,
            "file_path": c.file_path if c else None, "start_line": c.start_line if c else None, "end_line": c.end_line if c else None,
            "evidence_snippet": lf.snippet, "snippet_start_line": c.start_line if c else None, "reasoning": lf.reasoning,
            "impact": lf.impact, "remediation": lf.remediation, "cwe": None, "tags": ["llm"], "references": [],
            "suppressed": lf.validation_status != "verified_citation", "suppression_reason": lf.rejection_reason,
            "controls": _control_refs(control_ids, controls_by_id), "requires_human_review": True,
            "extra": {"quote": c.quote if c else None, "rejection_reason": lf.rejection_reason},
        })
    # order: severity, confidence, path
    findings.sort(key=lambda f: (-SEVERITY_RANK[f["severity"]], -CONFIDENCE_RANK[f["confidence"]], f["file_path"] or "", f["start_line"] or 0))
    for idx, f in enumerate(findings, start=1):
        f["id"] = f"F-{idx:04d}"
        f["priority_score"], f["priority_tier"] = priority_of(f)
    return findings


def summarise(findings: list[dict]) -> dict:
    active = [f for f in findings if not f["suppressed"]]
    by_sev = {s: sum(1 for f in active if f["severity"] == s) for s in SEVERITY_ORDER}
    return {
        "total_findings": len(active), "by_severity": by_sev,
        "critical": by_sev["critical"], "high": by_sev["high"], "medium": by_sev["medium"], "low": by_sev["low"], "info": by_sev["info"],
        "suppressed_or_rejected": len(findings) - len(active),
        "llm_findings_verified": sum(1 for f in active if f["origin"] == "llm"),
        "requires_human_review": sum(1 for f in active if f["requires_human_review"]),
    }


def remediation_plan(findings: list[dict]) -> dict:
    active = sorted([f for f in findings if not f["suppressed"]], key=lambda f: -f["priority_score"])
    tiers: dict[str, list[dict]] = {"fix_now": [], "plan": [], "backlog": []}
    for f in active:
        tiers[f["priority_tier"]].append({"id": f["id"], "title": f["title"], "severity": f["severity"], "confidence": f["confidence"],
                                          "file_path": f["file_path"], "start_line": f["start_line"], "priority_score": f["priority_score"],
                                          "remediation": f["remediation"]})
    return {"model": PRIORITY_MODEL, "tiers": tiers}


def build_report_from_context(ctx: "AuditContext") -> dict:
    fws = load_frameworks()
    findings = build_findings(ctx)
    fp_to_ids: dict[str, list[str]] = {}
    for f in findings:
        fp_to_ids.setdefault(f["fingerprint"], []).append(f["id"])
    cov = coverage_summary(ctx.controls, ctx.assessments)
    controls_by_id = {c.id: c for c in ctx.controls}
    assessments = []
    for a in ctx.assessments:
        c = controls_by_id[a.control_id]
        ids = sorted({i for fp in a.issue_fingerprints for i in fp_to_ids.get(fp, [])})
        llm_ids = [f["id"] for f in findings if f["origin"] == "llm" and not f["suppressed"] and any(x["control_id"] == a.control_id for x in f["controls"])]
        assessments.append({
            "control_id": a.control_id, "framework": a.framework, "ref": c.ref, "title": c.title, "category": c.category,
            "assessability": c.assessability, "status": a.status, "rationale": a.rationale, "assessed_by": a.assessed_by,
            "confidence": a.confidence, "finding_ids": ids + llm_ids, "evidence": a.evidence,
            "retrieved_context": ctx.retrievals.get(a.control_id, []), "llm_validation": a.llm_validation,
            "limitations": c.limitations,
        })
    summary = summarise(findings)
    fw_summaries = []
    for fid in ctx.frameworks:
        fw = fws[fid]
        cv = cov.get(fid, {})
        fw_summaries.append({**fw.meta(), "coverage": cv,
                             "controls_assessed": cv.get("automatic", 0) + cv.get("partial", 0),
                             "controls_with_findings": cv.get("potentially_non_compliant", 0),
                             "controls_requiring_human_verification": cv.get("requires_human_verification", 0),
                             "controls_not_assessable": cv.get("status_not_assessable", 0)})
    now = datetime.now(timezone.utc).isoformat()
    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "generated_at": now,
        "tool": {"name": "AutoAudit.AI", "version": __version__},
        "disclaimer": DISCLAIMER,
        "audit": {"id": ctx.audit_id, "started_at": ctx.started_at.isoformat(), "analysis_mode": ctx.llm_meta.get("mode", "deterministic"),
                  "llm": {k: v for k, v in ctx.llm_meta.items() if k != "reason"}, "stages": dict(ctx.stage_status)},
        "repository": {**ctx.metadata, "dependency_summary": {k: ctx.dependency_meta.get(k) for k in ("dependency_count", "manifests", "lockfiles", "ecosystems", "osv_status")}},
        "executive_summary": {
            "repository": ctx.repository_name, "commit_sha": ctx.commit_sha, "branch": ctx.branch,
            "frameworks": [fws[f].name for f in ctx.frameworks], "audit_timestamp": now, **summary,
            "assessment_limitations": LIMITATIONS,
        },
        "frameworks": fw_summaries,
        "control_assessments": assessments,
        "findings": findings,
        "remediation_plan": remediation_plan(findings),
        "scanners": [{"scanner": r.scanner, "status": r.status, "version": r.version, "issue_count": r.issue_count,
                      "duration_ms": r.duration_ms, "error": r.error} for r in ctx.scanner_runs],
        "security_events": ctx.security_events,
        "validation": ctx.validation,
    }


def compare_reports(base: dict, head: dict) -> dict[str, Any]:
    """Historical comparison by finding fingerprint (stable across line shifts when the flagged line is unchanged)."""
    def active(r: dict) -> dict[str, dict]:
        return {f["fingerprint"]: f for f in r.get("findings", []) if not f.get("suppressed")}

    a, b = active(base), active(head)
    new = [b[k] for k in b.keys() - a.keys()]
    resolved = [a[k] for k in a.keys() - b.keys()]
    persisting = [b[k] for k in b.keys() & a.keys()]

    def brief(f: dict) -> dict:
        return {k: f.get(k) for k in ("id", "title", "severity", "file_path", "start_line", "rule_id")}

    sev = lambda r: (r.get("executive_summary") or {}).get("by_severity", {})  # noqa: E731
    base_status = {c["control_id"]: c["status"] for c in base.get("control_assessments", [])}
    changes = [{"control_id": c["control_id"], "ref": c["ref"], "framework": c["framework"], "from": base_status[c["control_id"]], "to": c["status"]}
               for c in head.get("control_assessments", []) if c["control_id"] in base_status and base_status[c["control_id"]] != c["status"]]
    return {
        "base": {"audit_id": (base.get("audit") or {}).get("id"), "commit_sha": (base.get("executive_summary") or {}).get("commit_sha"), "generated_at": base.get("generated_at")},
        "head": {"audit_id": (head.get("audit") or {}).get("id"), "commit_sha": (head.get("executive_summary") or {}).get("commit_sha"), "generated_at": head.get("generated_at")},
        "new_findings": [brief(f) for f in sorted(new, key=lambda f: -SEVERITY_RANK[f["severity"]])],
        "resolved_findings": [brief(f) for f in sorted(resolved, key=lambda f: -SEVERITY_RANK[f["severity"]])],
        "persisting_count": len(persisting),
        "severity_delta": {s: sev(head).get(s, 0) - sev(base).get(s, 0) for s in SEVERITY_ORDER},
        "control_status_changes": changes,
    }
