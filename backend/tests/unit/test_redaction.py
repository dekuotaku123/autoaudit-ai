import logging

from app.core.logging import SecretScrubFilter
from app.redaction.engine import Redactor, RedactionRule, contains_unredacted_secret
from app.redaction.patterns import scrub_text

PRIVATE_KEY = """-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gunVTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u
-----END RSA PRIVATE KEY-----"""

CASES = {
    "aws_access_key_id": 'AWS_ACCESS_KEY_ID = "AKIAZ7DUMMYTESTKEY01"',
    "github_token": "token = ghp_DUMMY0000000000000000000000000000dummy",
    "google_api_key": 'maps_key: "AIzaSyDUMMY-dummy_DUMMY0000000000000000"',
    "slack_token": "SLACK=xoxb-123456789012-DUMMYdummyDUMMY",
    "stripe_key": 'stripe.api_key = "sk_live_DUMMY00000000000000000000"',
    "jwt": "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dummySignatureValue123",
    "url_credentials": 'DATABASE_URL = "postgresql://admin:Pa55w0rd-dummy@db.example.net:5432/app"',
    "secret_assignment": 'db_password = "Hunter2-Dummy-Password"',
    "secret_env_assignment": "ADMIN_PASSWORD=Clinic-Admin-Dummy-2024",
}
VALUES = {
    "aws_access_key_id": "AKIAZ7DUMMYTESTKEY01",
    "github_token": "ghp_DUMMY0000000000000000000000000000dummy",
    "google_api_key": "AIzaSyDUMMY-dummy_DUMMY0000000000000000",
    "slack_token": "xoxb-123456789012-DUMMYdummyDUMMY",
    "stripe_key": "sk_live_DUMMY00000000000000000000",
    "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dummySignatureValue123",
    "url_credentials": "Pa55w0rd-dummy",
    "secret_assignment": "Hunter2-Dummy-Password",
    "secret_env_assignment": "Clinic-Admin-Dummy-2024",
}


def test_each_known_secret_type_is_redacted():
    r = Redactor()
    for kind, text in CASES.items():
        out = r.redact_text(text)
        assert VALUES[kind] not in out, f"{kind} leaked: {out}"
        assert "[REDACTED:" in out
        assert not contains_unredacted_secret(out), kind


def test_private_key_block_redacted_entirely():
    out = Redactor().redact_text(f"key = '''{PRIVATE_KEY}'''")
    assert "MIIEowIBAAKCAQEA" not in out
    assert "[REDACTED:private_key:" in out


def test_structure_is_preserved():
    out = Redactor().redact_text('DATABASE_URL = "postgresql://admin:Pa55w0rd-dummy@db.example.net:5432/app"')
    assert out.startswith('DATABASE_URL = "postgresql://admin:[REDACTED:url_credentials:')
    assert "@db.example.net:5432/app" in out


def test_placeholders_are_stable_and_distinct():
    r = Redactor()
    a = r.redact_text('password = "first-dummy-pass"')
    b = r.redact_text('other_password = "first-dummy-pass"')
    c = r.redact_text('password = "second-dummy-pass"')
    ph = lambda s: s[s.index("[REDACTED"):s.index("]") + 1]  # noqa: E731
    assert ph(a) == ph(b)
    assert ph(a) != ph(c)


def test_known_secrets_from_gitleaks_are_redacted_even_without_pattern():
    r = Redactor(known_secrets=["opaque-internal-token-77"])
    out = r.redact_text("headers['X-Internal'] = build('opaque-internal-token-77')")
    assert "opaque-internal-token-77" not in out
    assert "[REDACTED:known_secret:" in out


def test_custom_rules():
    r = Redactor(extra_rules=[RedactionRule("employee_id", r"EMP-\d{6}")])
    assert "EMP-123456" not in r.redact_text("owner: EMP-123456")


def test_pii_redaction():
    out = Redactor().redact_text("contact jane.doe@hospital.example, card 4111 1111 1111 1111")
    assert "jane.doe@hospital.example" not in out
    assert "4111 1111 1111 1111" not in out


def test_non_secrets_untouched():
    text = "def add(a, b):\n    return a + b  # simple\nprint('password reset email sent')"
    assert Redactor(include_pii=False).redact_text(text) == text


def test_contains_unredacted_secret_detects_leak():
    assert contains_unredacted_secret('key = "AKIAZ7DUMMYTESTKEY01"')
    assert contains_unredacted_secret("value is hidden", known_secrets=["hidden"]) is True
    assert not contains_unredacted_secret("nothing sensitive here")


def test_log_scrubber():
    assert "AKIAZ7DUMMYTESTKEY01" not in scrub_text("using key AKIAZ7DUMMYTESTKEY01 now")
    rec = logging.LogRecord("t", logging.INFO, __file__, 1, "token %s", ("ghp_DUMMY0000000000000000000000000000dummy",), None)
    SecretScrubFilter().filter(rec)
    assert "ghp_DUMMY" not in rec.getMessage()
