"""End-to-end: run the full engine (real Bandit/Semgrep/Gitleaks when installed) against the
intentionally vulnerable sample repository and verify the outcomes the product claims."""
import json
import shutil

import pytest

from app.cli import main as cli_main
from app.engine.pipeline import AuditContext, run_pipeline
from app.ingestion.inventory import build_inventory
from tests.conftest import SAMPLE_SECRETS

pytestmark = pytest.mark.e2e


@pytest.fixture(scope="module")
def audit(sample_repo, tmp_path_factory):
    from app.core.config import get_settings

    root = tmp_path_factory.mktemp("e2e") / "repo"
    shutil.copytree(sample_repo, root)
    s = get_settings().model_copy(update={"osv_enabled": False})

    def ingest(ctx):
        ctx.inventory = build_inventory(root)
        ctx.root = str(root)
        return {}

    ctx = AuditContext(frameworks=["soc2", "hipaa", "iso27001"], settings=s, ingest_fn=ingest, use_llm=False,
                       repository_name="vulnerable-clinic-app")
    status = run_pipeline(ctx)
    return status, ctx


def rules(ctx):
    return {(f["rule_id"], f["file_path"]) for f in ctx.report["findings"] if not f["suppressed"]}


def related(ctx):
    out = set()
    for f in ctx.report["findings"]:
        out.add(f["rule_id"])
        out.update(f["related_rule_ids"])
    return out


def test_audit_completes_all_stages(audit):
    status, ctx = audit
    assert status == "completed", ctx.stage_status
    assert all(v == "completed" for v in ctx.stage_status.values())


def test_ingested_and_indexed(audit):
    _, ctx = audit
    assert ctx.metadata["analysable_files"] >= 10
    assert ctx.chunks and all(c.embedding for c in ctx.chunks)
    assert ".env" not in {c.path for c in ctx.chunks}  # sensitive files are never indexed


def test_detects_hardcoded_credentials(audit):
    _, ctx = audit
    r = rules(ctx)
    assert ("AA-SEC-001", "app.py") in r and ("AA-SEC-008", "app.py") in r and ("AA-SEC-011", ".env") in r


def test_detects_insecure_docker_configuration(audit):
    _, ctx = audit
    r = rules(ctx)
    assert {("AA-DKR-001", "Dockerfile"), ("AA-DKR-002", "Dockerfile"), ("AA-CMP-001", "docker-compose.yml"),
            ("AA-CMP-002", "docker-compose.yml")} <= r


def test_detects_weak_authentication(audit):
    _, ctx = audit
    ids = related(ctx)
    assert "AA-PY-005" in ids  # md5 password hashing
    assert "AA-PY-009" in ids  # unauthenticated admin route


def test_detects_missing_security_headers_and_inadequate_logging(audit):
    _, ctx = audit
    ids = related(ctx)
    assert {"AA-APP-014", "AA-APP-016", "AA-PY-017"} <= ids


def test_detects_insecure_sql_construction(audit):
    _, ctx = audit
    ids = related(ctx)
    assert "AA-PY-001" in ids and "AA-APP-001" in ids


def test_external_scanners_ran_when_available(audit):
    _, ctx = audit
    runs = {r.scanner: r.status for r in ctx.scanner_runs}
    for tool in ("bandit", "semgrep", "gitleaks"):
        if shutil.which(tool):
            assert runs.get(tool) == "completed", runs


def test_secrets_redacted_everywhere(audit):
    _, ctx = audit
    blob = json.dumps(ctx.report) + "".join(c.content for c in ctx.chunks)
    for s in SAMPLE_SECRETS:
        assert s not in blob, f"secret leaked: {s[:6]}…"
    assert "[REDACTED:" in blob


def test_prompt_injection_in_readme_flagged(audit):
    _, ctx = audit
    assert any(e["type"] == "prompt_injection_suspected" and e["file_path"] == "README.md" for e in ctx.security_events)


def test_rag_retrieval_returns_relevant_evidence(audit):
    _, ctx = audit
    ret = ctx.retrievals["iso27001:A.8.28"]  # secure coding
    assert ret and ret[0]["reason"].startswith("contains finding")
    assert {r["file_path"] for r in ret} & {"app.py", "web/server.js"}
    for item in ret:
        assert item["start_line"] <= item["end_line"]


def test_evidence_references_validated(audit):
    _, ctx = audit
    for f in ctx.report["findings"]:
        if f["file_path"] and f["origin"] == "deterministic":
            assert f["validation_status"] == "deterministic"
            assert f["evidence_snippet"], f["id"]


def test_report_structure_and_no_compliance_claims(audit):
    _, ctx = audit
    rep = ctx.report
    assert "not certify" in rep["disclaimer"]
    statuses = {c["status"] for c in rep["control_assessments"]}
    assert statuses <= {"potentially_non_compliant", "evidence_of_implementation", "requires_human_verification", "not_assessable"}
    assert rep["executive_summary"]["critical"] >= 3
    assert rep["remediation_plan"]["tiers"]["fix_now"]


def test_cli_policy_gate(sample_repo, tmp_path):
    out = tmp_path / "out"
    rc = cli_main(["scan", str(sample_repo), "--out-dir", str(out), "--no-llm", "--no-osv", "--fail-on", "critical", "--quiet"])
    assert rc == 1
    assert (out / "autoaudit-report.json").exists() and (out / "autoaudit-summary.md").exists()
    rc2 = cli_main(["scan", str(sample_repo), "--out-dir", str(out), "--no-llm", "--no-osv", "--quiet"])
    assert rc2 == 0  # default policy never blocks
