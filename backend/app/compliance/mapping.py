"""Deterministic compliance mapping and control assessment.

Rules:
  * A finding maps to every automatically/partially assessable control whose evidence_tags
    intersect the finding's tags. The mapping is transparent and documented in docs/FRAMEWORKS.md.
  * Control status is never "compliant". Possible statuses:
      potentially_non_compliant   - at least one active (non-suppressed, non-info) mapped finding
      evidence_of_implementation  - no mapped findings, and positive evidence detected
      requires_human_verification - no automated evidence either way, or the control needs human evidence
      not_assessable              - cannot be assessed from repository contents
  * Absence of findings is NOT treated as proof of compliance.
"""
from __future__ import annotations

from collections import defaultdict

from app.compliance.controls import Control
from app.engine.types import SEVERITY_RANK, ComplianceStatus, ControlAssessment, Evidence, Issue

ASSESSABLE = {"automatic", "partial"}


def controls_for_tags(tags: list[str], controls: list[Control]) -> list[Control]:
    ts = set(tags)
    return [c for c in controls if c.assessability in ASSESSABLE and ts.intersection(c.evidence_tags)]


def map_issues(issues: list[Issue], controls: list[Control]) -> dict[str, list[str]]:
    """fingerprint -> [control ids]"""
    return {i.fingerprint: [c.id for c in controls_for_tags(i.tags, controls)] for i in issues}


def _active(issue: Issue) -> bool:
    return not issue.suppressed and SEVERITY_RANK[issue.severity] > 0


def assess_controls(controls: list[Control], issues: list[Issue], evidence: list[Evidence],
                    mapping: dict[str, list[str]] | None = None) -> list[ControlAssessment]:
    mapping = mapping or map_issues(issues, controls)
    by_control: dict[str, list[Issue]] = defaultdict(list)
    for issue in issues:
        for cid in mapping.get(issue.fingerprint, []):
            by_control[cid].append(issue)
    ev_by_tag: dict[str, list[Evidence]] = defaultdict(list)
    for e in evidence:
        ev_by_tag[e.tag].append(e)

    out: list[ControlAssessment] = []
    for c in controls:
        related_ev = []
        for t in c.evidence_tags:
            related_ev.extend(ev_by_tag.get(t, []))
        ev_dicts = [{"rule_id": e.rule_id, "title": e.title, "file_path": e.file_path, "line": e.start_line, "tag": e.tag}
                    for e in related_ev[:10]]
        if c.assessability == "not_assessable":
            out.append(ControlAssessment(c.id, c.framework, ComplianceStatus.NOT_ASSESSABLE.value,
                                         "This control cannot be assessed from repository contents.", "deterministic", confidence="high"))
            continue
        if c.assessability == "requires_human_evidence":
            rationale = "Requires human evidence (policies, records, interviews)."
            if ev_dicts:
                rationale += f" {len(related_ev)} related repository artefact(s) may support the auditor's review."
            out.append(ControlAssessment(c.id, c.framework, ComplianceStatus.REQUIRES_HUMAN_VERIFICATION.value, rationale,
                                         "deterministic", evidence=ev_dicts, confidence="high"))
            continue
        mapped = by_control.get(c.id, [])
        active = [i for i in mapped if _active(i)]
        if active:
            worst = max(active, key=lambda i: SEVERITY_RANK[i.severity])
            counts: dict[str, int] = defaultdict(int)
            for i in active:
                counts[i.severity] += 1
            summary = ", ".join(f"{n} {s}" for s, n in sorted(counts.items(), key=lambda kv: -SEVERITY_RANK[kv[0]]))
            rationale = (f"{len(active)} active finding(s) mapped to this control ({summary}); most severe: "
                         f"{worst.title} in {worst.file_path or 'repository'}.")
            if ev_dicts:
                rationale += f" {len(related_ev)} positive evidence item(s) were also found."
            out.append(ControlAssessment(c.id, c.framework, ComplianceStatus.POTENTIALLY_NON_COMPLIANT.value, rationale,
                                         "deterministic", [i.fingerprint for i in mapped], ev_dicts,
                                         confidence="high" if any(i.confidence == "high" for i in active) else "medium"))
        elif related_ev:
            kinds = sorted({e.title for e in related_ev})[:5]
            rationale = ("No mapped findings; positive evidence detected: " + "; ".join(kinds) + ". "
                         "Evidence suggests implementation but does not prove compliance")
            rationale += "." if c.assessability == "automatic" else "; operating effectiveness requires human verification."
            out.append(ControlAssessment(c.id, c.framework, ComplianceStatus.EVIDENCE_OF_IMPLEMENTATION.value, rationale,
                                         "deterministic", [i.fingerprint for i in mapped], ev_dicts, confidence="medium"))
        else:
            out.append(ControlAssessment(
                c.id, c.framework, ComplianceStatus.REQUIRES_HUMAN_VERIFICATION.value,
                "No automated findings and no positive evidence were detected. Absence of findings is not proof of compliance; "
                "human verification is required.", "deterministic", [i.fingerprint for i in mapped], [], confidence="low"))
    return out


def coverage_summary(controls: list[Control], assessments: list[ControlAssessment]) -> dict[str, dict]:
    """Per-framework coverage. Definitions are included in the output so reports are self-describing."""
    by_fw: dict[str, dict] = {}
    status_by_id = {a.control_id: a for a in assessments}
    for c in controls:
        fw = by_fw.setdefault(c.framework, {
            "total_controls": 0, "automatic": 0, "partial": 0, "requires_human_evidence": 0, "not_assessable": 0,
            "potentially_non_compliant": 0, "evidence_of_implementation": 0, "requires_human_verification": 0,
            "status_not_assessable": 0, "controls_with_repository_evidence": 0,
        })
        fw["total_controls"] += 1
        fw[c.assessability] += 1
        a = status_by_id.get(c.id)
        if a:
            key = "status_not_assessable" if a.status == "not_assessable" else a.status
            fw[key] += 1
            if a.issue_fingerprints or a.evidence:
                fw["controls_with_repository_evidence"] += 1
    for fw in by_fw.values():
        total = fw["total_controls"] or 1
        fw["automated_coverage_pct"] = round(100 * (fw["automatic"] + fw["partial"]) / total, 1)
        fw["evidence_coverage_pct"] = round(100 * fw["controls_with_repository_evidence"] / total, 1)
        fw["definitions"] = {
            "automated_coverage_pct": "Share of the framework's controls that are automatically or partially assessable from "
                                      "repository contents (a property of the control catalogue, not of this repository).",
            "evidence_coverage_pct": "Share of the framework's controls for which this audit found at least one mapped finding or "
                                     "positive evidence item in the repository. It is NOT a compliance percentage.",
        }
    return by_fw
