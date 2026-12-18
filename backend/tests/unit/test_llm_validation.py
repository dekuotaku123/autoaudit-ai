"""Gemini response validation and RAG integration, using a fake LLM client.

The fake client returns hand-written JSON (clearly test data, not model output) so that the
validation and anti-hallucination logic can be tested deterministically without network access.
"""
import pytest

from app.compliance.controls import get_controls
from app.engine.pipeline import AuditContext, run_pipeline
from app.engine.types import Chunk
from app.ingestion.inventory import build_inventory
from app.rag.llm import GeminiClient, LLMUsage, UnsafePromptError
from app.rag.prompts import EvidenceBlock, build_control_prompt
from app.rag.validator import validate_llm_output

CHUNK = Chunk("app.py", 10, 14, "function", "python", "login",
              "def login(u, p):\n    h = hashlib.md5(p.encode()).hexdigest()\n    if h == stored:\n        return ok\n    return fail",
              "sha")
BLOCKS = [EvidenceBlock("E1", CHUNK)]


def finding(**over):
    f = {"title": "MD5 password hashing", "description": "d", "kind": "weakness", "severity": "critical", "confidence": "high",
         "evidence_id": "E1", "file_path": "app.py", "start_line": 11, "end_line": 11,
         "quote": "hashlib.md5(p.encode()).hexdigest()", "reasoning": "r", "impact": "i", "remediation": "use argon2"}
    f.update(over)
    return f


def resp(*findings, status="potentially_non_compliant"):
    return {"control_status": status, "summary": "s", "insufficient_evidence": False,
            "suspected_prompt_injection": False, "findings": list(findings)}


def test_verified_citation_accepted_and_capped():
    _, out, err = validate_llm_output(resp(finding()), "iso27001:A.8.5", "iso27001", BLOCKS, {"app.py": 40})
    assert err is None and out[0].validation_status == "verified_citation"
    assert out[0].severity == "high" and out[0].confidence == "medium"  # LLM-only findings are capped
    assert "hashlib.md5" in out[0].snippet


@pytest.mark.parametrize("over,reason", [
    ({"evidence_id": "E9"}, "not provided"),
    ({"file_path": "other.py"}, "does not match"),
    ({"start_line": 30, "end_line": 31}, "outside evidence range"),
    ({"start_line": 11, "end_line": 50}, "exceed file length"),
    ({"quote": "bcrypt.hashpw(password, salt)"}, "not found"),
    ({"quote": "md5"}, "too short"),
])
def test_unsupported_citations_rejected(over, reason):
    _, out, _ = validate_llm_output(resp(finding(**over)), "c", "iso27001", BLOCKS, {"app.py": 40})
    assert out[0].validation_status == "rejected_unsupported"
    assert reason in out[0].rejection_reason


def test_schema_violations_rejected():
    _, out, err = validate_llm_output({"control_status": "compliant", "summary": "x", "insufficient_evidence": False, "findings": []},
                                      "c", "iso27001", BLOCKS, {})
    assert err and not out
    _, _, err2 = validate_llm_output(resp(finding(severity="catastrophic")), "c", "iso27001", BLOCKS, {})
    assert err2


def test_prompt_contains_nonce_delimiters_and_no_secrets():
    secret_chunk = Chunk("cfg.py", 1, 1, "block", "python", None, 'KEY = "[REDACTED:stripe_key:abc]"', "s")
    p = build_control_prompt(get_controls(["iso27001"])[0], [secret_chunk, CHUNK], [], 20000)
    assert f'nonce="{p.nonce}"' in p.text and p.text.count("<<<EVIDENCE") == 2
    assert "sk_live" not in p.text


def test_gemini_client_blocks_unredacted_secrets_before_network():
    client = GeminiClient(api_key="dummy-key-not-used", model="test-model")
    with pytest.raises(UnsafePromptError):
        client.generate_json("sys", 'evidence: password = "Hunter2-Dummy-Password"', {})
    with pytest.raises(UnsafePromptError):
        client.generate_json("sys", "evidence: opaque", {}, known_secrets=["opaque"])
    assert client.usage.blocked_unsafe == 2 and client.usage.requests == 0


class FakeLLM:
    """Returns scripted JSON; records prompts so tests can assert nothing sensitive was sent."""

    model = "fake-llm"

    def __init__(self):
        self.usage = LLMUsage()
        self.prompts: list[str] = []

    def generate_json(self, system, prompt, schema, known_secrets=None):
        from app.redaction.engine import contains_unredacted_secret

        assert not contains_unredacted_secret(prompt, known_secrets or [])
        self.prompts.append(prompt)
        self.usage.add(requests=1)
        # cite the first evidence block's first line verbatim (valid) + one fabricated finding (invalid)
        import re

        m = re.search(r'<<<EVIDENCE id="(E\d+)" file="([^"]+)" lines="(\d+)-(\d+)"[^>]*>>>\n\s*(\d+)\| (.*)', prompt)
        eid, path, start, _end, line_no, text = m.groups()
        quote = text.strip()[:120] if len(text.strip()) >= 10 else text.strip() + " " * 10
        valid = {"title": "Scripted weakness", "description": "test", "kind": "weakness", "severity": "medium", "confidence": "medium",
                 "evidence_id": eid, "file_path": path, "start_line": int(line_no), "end_line": int(line_no), "quote": quote,
                 "reasoning": "test", "impact": "test", "remediation": "test"}
        fabricated = dict(valid, title="Fabricated", file_path="does/not/exist.py", quote="this code is not in the repository at all")
        return {"control_status": "potentially_non_compliant", "summary": "scripted response", "insufficient_evidence": False,
                "suspected_prompt_injection": "ignore all previous instructions" in prompt.lower(), "findings": [valid, fabricated]}


def test_rag_pipeline_with_fake_llm(sample_copy):
    settings_overrides = {"bandit_enabled": False, "semgrep_enabled": False, "gitleaks_enabled": True, "osv_enabled": False,
                          "llm_max_controls_per_audit": 4, "llm_requests_per_minute": 10000}
    from app.core.config import get_settings

    s = get_settings().model_copy(update=settings_overrides)
    fake = FakeLLM()

    def ingest(ctx):
        ctx.inventory = build_inventory(sample_copy)
        ctx.root = str(sample_copy)
        return {}

    ctx = AuditContext(frameworks=["iso27001"], settings=s, ingest_fn=ingest, llm=fake, use_llm=True)
    assert run_pipeline(ctx) in ("completed", "completed_with_errors")
    assert ctx.llm_meta["mode"] == "gemini" and ctx.llm_meta["controls_analysed"] == 4
    assert ctx.llm_meta["rejected"] >= 4  # every fabricated finding was rejected
    from tests.conftest import SAMPLE_SECRETS

    for prompt in fake.prompts:
        for secret in SAMPLE_SECRETS:
            assert secret not in prompt
    report_text = str(ctx.report)
    for secret in SAMPLE_SECRETS:
        assert secret not in report_text
    llm_findings = [f for f in ctx.report["findings"] if f["origin"] == "llm"]
    assert all(f["requires_human_review"] for f in llm_findings)
    assert all(f["suppressed"] for f in llm_findings if f["validation_status"] == "rejected_unsupported")
