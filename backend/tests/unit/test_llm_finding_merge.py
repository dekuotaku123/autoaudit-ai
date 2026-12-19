"""One issue reported by the LLM under several controls becomes a single finding mapped to all of them."""
from __future__ import annotations

from app.compliance.controls import get_controls
from app.engine.pipeline import AuditContext
from app.engine.types import Citation, LLMFinding
from app.reporting.builder import build_findings


def _lf(control_id: str, severity: str, title: str = "Permissive CORS configuration", line: int = 18) -> LLMFinding:
    return LLMFinding(framework=control_id.split(":")[0], control_id=control_id, title=title, description="d", severity=severity,
                      confidence="medium", status="potentially_non_compliant",
                      citations=[Citation("app.py", line, line, 'CORS(app, origins="*")')], reasoning="r", impact="i",
                      remediation="m", validation_status="verified_citation")


def test_same_issue_under_two_controls_is_merged():
    controls = get_controls(["soc2", "iso27001"])
    ids = [c.id for c in controls]
    a, b = next(i for i in ids if i.startswith("soc2:")), next(i for i in ids if i.startswith("iso27001:"))
    ctx = AuditContext(frameworks=["soc2", "iso27001"], controls=controls)
    ctx.llm_findings = [_lf(b, "low"), _lf(a, "medium"), _lf(a, "low", title="Something else", line=30)]

    out = [f for f in build_findings(ctx) if f["origin"] == "llm"]
    assert len(out) == 2
    cors = next(f for f in out if f["title"].startswith("Permissive"))
    assert {c["control_id"] for c in cors["controls"]} == {a, b}
    assert cors["severity"] == "medium"
    assert cors["fingerprint"] == min([_lf(a, "x"), _lf(b, "x")], key=lambda f: f.control_id).fingerprint
