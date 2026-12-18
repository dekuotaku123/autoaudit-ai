import copy

from app.cli import evaluate_policy
from app.reporting.builder import compare_reports, priority_of
from app.reporting.exporters import to_html, to_markdown, to_pdf


def minimal_report(findings=None):
    findings = findings or []
    by = {s: sum(1 for f in findings if f["severity"] == s and not f["suppressed"]) for s in ("critical", "high", "medium", "low", "info")}
    return {
        "schema_version": "1.0", "generated_at": "2026-01-01T00:00:00Z", "tool": {"name": "AutoAudit.AI", "version": "t"},
        "disclaimer": "not a certification", "audit": {"id": "a1", "analysis_mode": "deterministic", "llm": {}, "stages": {}},
        "repository": {},
        "executive_summary": {"repository": "r", "commit_sha": "abc", "branch": "main", "frameworks": ["ISO 27001"],
                              "audit_timestamp": "t", "total_findings": sum(by.values()), "by_severity": by, **by,
                              "suppressed_or_rejected": 0, "llm_findings_verified": 0, "requires_human_review": 0,
                              "assessment_limitations": ["x"]},
        "frameworks": [{"id": "iso27001", "name": "ISO 27001", "version": "2022", "controls_assessed": 1, "controls_with_findings": 1,
                        "controls_requiring_human_verification": 0, "controls_not_assessable": 0,
                        "coverage": {"total_controls": 1, "automated_coverage_pct": 100.0, "evidence_coverage_pct": 100.0,
                                     "evidence_of_implementation": 0, "requires_human_evidence": 0, "not_assessable": 0,
                                     "definitions": {"automated_coverage_pct": "a", "evidence_coverage_pct": "b"}}}],
        "control_assessments": [{"control_id": "iso27001:A.8.24", "framework": "iso27001", "ref": "A.8.24", "title": "Crypto",
                                 "assessability": "automatic", "status": "potentially_non_compliant", "rationale": "r", "finding_ids": ["F-0001"]}],
        "findings": findings, "remediation_plan": {"model": {"description": "m"}, "tiers": {"fix_now": [], "plan": [], "backlog": []}},
        "scanners": [{"scanner": "bandit", "status": "completed", "version": "1", "issue_count": 1, "duration_ms": 3, "error": None}],
        "security_events": [], "validation": {},
    }


def f(fid, sev, fp, title="t", conf="high", **kw):
    base = {"id": fid, "fingerprint": fp, "title": title, "severity": sev, "confidence": conf, "suppressed": False, "file_path": "a.py",
            "start_line": 1, "end_line": 1, "rule_id": "R", "sources": ["custom"], "controls": [], "validation_status": "deterministic",
            "description": "d", "evidence_snippet": "    1| x", "impact": "", "remediation": "fix", "reasoning": "r", "cwe": None,
            "requires_human_review": False, "tags": [], "extra": {}, "origin": "deterministic"}
    base.update(kw)
    return base


def test_html_export_escapes_repository_content():
    xss = f("F-0001", "high", "1", title='<script>alert("x")</script>', evidence_snippet='    1| "<img src=x onerror=alert(1)>"')
    html = to_html(minimal_report([xss]))
    assert "<script>alert" not in html and "&lt;script&gt;" in html
    assert "<img src=x" not in html


def test_pdf_export_produces_pdf():
    pdf = to_pdf(minimal_report([f("F-0001", "critical", "1", title="A <b>tag</b> & ampersand")]))
    assert pdf.startswith(b"%PDF") and len(pdf) > 2000


def test_markdown_summary_contains_policy_and_counts():
    rep = minimal_report([f("F-0001", "high", "1")])
    md = to_markdown(rep, evaluate_policy(rep, "high", "medium"))
    assert "FAIL" in md and "| 0 | 1 | 0 | 0 | 0 |" in md


def test_policy_gate_defaults_never_fail():
    rep = minimal_report([f("F-0001", "critical", "1")])
    assert evaluate_policy(rep, "none", "none")["outcome"] == "pass"
    assert evaluate_policy(rep, "critical", "medium")["outcome"] == "fail"
    rep2 = minimal_report([f("F-0001", "medium", "1")])
    assert evaluate_policy(rep2, "high", "medium")["outcome"] == "warn"
    rep3 = minimal_report([f("F-0001", "info", "1")])
    assert evaluate_policy(rep3, "low", "low")["outcome"] == "pass"  # informational ignored


def test_priority_model_is_ordered():
    crit = priority_of(f("a", "critical", "1"))
    high_low = priority_of(f("b", "high", "2", conf="low"))
    exposure = priority_of(f("c", "high", "3", tags=["secrets"]))
    plain = priority_of(f("d", "high", "4"))
    assert crit[1] == "fix_now" and high_low[1] == "plan"
    assert crit[0] > exposure[0] > plain[0] > high_low[0]


def test_historical_comparison():
    base = minimal_report([f("F-0001", "high", "fp1"), f("F-0002", "low", "fp2")])
    head = copy.deepcopy(base)
    head["findings"] = [f("F-0001", "high", "fp1"), f("F-0002", "critical", "fp3", title="new")]
    head["executive_summary"]["by_severity"] = {"critical": 1, "high": 1, "medium": 0, "low": 0, "info": 0}
    head["control_assessments"][0]["status"] = "evidence_of_implementation"
    cmp = compare_reports(base, head)
    assert [x["title"] for x in cmp["new_findings"]] == ["new"]
    assert len(cmp["resolved_findings"]) == 1 and cmp["persisting_count"] == 1
    assert cmp["severity_delta"]["critical"] == 1 and cmp["severity_delta"]["low"] == -1
    assert cmp["control_status_changes"][0]["to"] == "evidence_of_implementation"
