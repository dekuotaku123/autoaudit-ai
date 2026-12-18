"""Rule catalogue: secret rules, repository-level rules, dependency rules and the full registry."""
from __future__ import annotations

from app.scanners.iac import IAC_RULES
from app.scanners.python_ast import AST_RULES
from app.scanners.rules import LINE_RULES, Rule

_SECRET_REMEDIATION = (
    "Revoke/rotate the credential immediately (assume it is compromised once committed), remove it from the code and "
    "history, and load it at runtime from a secret manager or environment variable."
)

SECRET_RULES: dict[str, Rule] = {r.id: r for r in [
    Rule("AA-SEC-001", "AWS credential committed", "An AWS access key ID or secret access key appears in the repository.",
         "critical", "high", ("secrets", "iam"), _SECRET_REMEDIATION, cwe="CWE-798",
         impact="Anyone with repository access can act with the key's AWS permissions."),
    Rule("AA-SEC-002", "Private key committed", "A PEM/OpenSSH private key block appears in the repository.",
         "critical", "high", ("secrets", "cryptography"), _SECRET_REMEDIATION, cwe="CWE-321",
         impact="Impersonation of the key holder; decryption of protected traffic or data."),
    Rule("AA-SEC-003", "GitHub token committed", "A GitHub personal access / OAuth / app token appears in the repository.",
         "critical", "high", ("secrets",), _SECRET_REMEDIATION, cwe="CWE-798"),
    Rule("AA-SEC-004", "Google API key committed", "A Google API key appears in the repository.", "high", "high",
         ("secrets",), _SECRET_REMEDIATION, cwe="CWE-798"),
    Rule("AA-SEC-005", "Slack token or webhook committed", "A Slack token or incoming-webhook URL appears in the repository.",
         "high", "high", ("secrets",), _SECRET_REMEDIATION, cwe="CWE-798"),
    Rule("AA-SEC-006", "Payment provider secret key committed", "A Stripe secret or restricted key appears in the repository.",
         "critical", "high", ("secrets",), _SECRET_REMEDIATION, cwe="CWE-798"),
    Rule("AA-SEC-007", "Hard-coded password or secret", "A literal value is assigned to a password/secret/token/API-key variable or setting.",
         "high", "medium", ("secrets", "authentication"), _SECRET_REMEDIATION, cwe="CWE-798",
         false_positive_notes="Test fixtures and documented example values may match; values that look like placeholders are ignored."),
    Rule("AA-SEC-008", "Credentials embedded in connection string", "A URL/DSN embeds a username and password.",
         "high", "high", ("secrets", "data_protection"), _SECRET_REMEDIATION, cwe="CWE-798"),
    Rule("AA-SEC-010", "API token committed", "A provider API token (LLM, SendGrid, npm, Azure, JWT) appears in the repository.",
         "high", "medium", ("secrets",), _SECRET_REMEDIATION, cwe="CWE-798"),
    Rule("AA-SEC-011", "Sensitive file committed", "A file that conventionally holds secrets (.env, private key, keystore, credentials) is committed.",
         "high", "high", ("secrets", "configuration"),
         "Remove the file from the repository and history, add it to .gitignore, and rotate any values it contained.", cwe="CWE-538"),
    Rule("AA-SEC-020", "Secret detected by Gitleaks", "Gitleaks matched a known credential format.",
         "high", "high", ("secrets",), _SECRET_REMEDIATION, cwe="CWE-798"),
    Rule("AA-PII-002", "Possible payment card number in source", "A Luhn-valid number formatted like a payment card appears in the repository.",
         "medium", "low", ("pii", "data_protection"), "Remove real cardholder data; use documented test card numbers.", cwe="CWE-359"),
]}

REPO_RULES: dict[str, Rule] = {r.id: r for r in [
    Rule("AA-APP-014", "Security headers not configured",
         "A web application framework is used but no security-header middleware or header configuration (CSP, HSTS, "
         "X-Frame-Options, X-Content-Type-Options) was found anywhere in the repository.",
         "medium", "medium", ("security_headers", "configuration", "transport_security"),
         "Add security headers via middleware (helmet for Express, flask-talisman, Django SecurityMiddleware, or a reverse proxy) "
         "and verify them on the deployed service.", cwe="CWE-693",
         impact="Increases exposure to clickjacking, MIME sniffing and cross-site scripting.",
         false_positive_notes="Headers may be added by a reverse proxy/CDN outside this repository."),
    Rule("AA-APP-016", "No logging framework configured",
         "The application contains request-handling code but no logging framework configuration was found. Security-relevant "
         "events are unlikely to be recorded.",
         "medium", "medium", ("logging", "audit_logging", "monitoring"),
         "Configure structured application logging and record authentication, authorization and administrative events.",
         cwe="CWE-778", false_positive_notes="Logging may be configured by the hosting platform."),
    Rule("AA-PY-017", "Authentication event not logged",
         "A login/authentication handler does not log success or failure, so brute-force attempts and account misuse cannot be audited.",
         "low", "medium", ("logging", "audit_logging", "authentication"),
         "Log authentication successes and failures (without credentials) with user identifier, source IP and timestamp.", cwe="CWE-778"),
    Rule("AA-DEP-001", "Unpinned dependencies",
         "Dependencies are declared with ranges or without versions, so builds can pull unreviewed versions.",
         "low", "high", ("dependency", "change_management", "vulnerability_management"),
         "Pin exact versions (or commit a lockfile) and update deliberately through reviewed changes.", cwe="CWE-1357"),
    Rule("AA-DEP-002", "No dependency lockfile",
         "A package manifest is present without a lockfile, so transitive dependency versions are not fixed.",
         "low", "high", ("dependency", "change_management"), "Commit the package manager's lockfile.", cwe="CWE-1357"),
    Rule("AA-DEP-003", "Dependency with known vulnerability",
         "A pinned dependency version is affected by a published advisory (OSV.dev).",
         "medium", "high", ("dependency", "vulnerability_management"),
         "Upgrade to a fixed version; if no fix exists, assess exploitability and apply compensating controls.", cwe="CWE-1395"),
]}

ALL_RULES: dict[str, Rule] = {**{r.id: r for r in LINE_RULES}, **AST_RULES, **IAC_RULES, **SECRET_RULES, **REPO_RULES}

# --- external scanner normalisation tables --------------------------------
BANDIT_TAGS: dict[str, tuple[str, ...]] = {
    "B101": ("secure_development",), "B102": ("injection",), "B103": ("access_control",), "B104": ("network_security",),
    "B105": ("secrets",), "B106": ("secrets",), "B107": ("secrets",), "B108": ("secure_development",),
    "B110": ("error_handling", "logging"), "B112": ("error_handling",), "B113": ("availability",),
    "B201": ("debug", "configuration"), "B202": ("secure_development",),
    "B301": ("deserialization",), "B302": ("deserialization",), "B303": ("cryptography",), "B304": ("cryptography",),
    "B305": ("cryptography",), "B306": ("secure_development",), "B307": ("injection",), "B308": ("injection",),
    "B310": ("input_validation",), "B311": ("cryptography",), "B312": ("transport_security",), "B313": ("input_validation",),
    "B314": ("input_validation",), "B320": ("input_validation",), "B321": ("transport_security",), "B323": ("transport_security",),
    "B324": ("cryptography",), "B401": ("transport_security",), "B402": ("transport_security",), "B403": ("deserialization",),
    "B404": ("injection",), "B501": ("transport_security",), "B502": ("transport_security",), "B503": ("transport_security",),
    "B504": ("transport_security",), "B505": ("cryptography",), "B506": ("deserialization",), "B507": ("transport_security",),
    "B508": ("network_security",), "B509": ("network_security",), "B601": ("injection",), "B602": ("injection",),
    "B603": ("injection",), "B604": ("injection",), "B605": ("injection",), "B606": ("injection",), "B607": ("injection",),
    "B608": ("injection", "input_validation"), "B609": ("injection",), "B610": ("injection",), "B611": ("injection",),
    "B612": ("injection",), "B701": ("injection", "input_validation"), "B702": ("injection",), "B703": ("injection",),
}
BANDIT_NOISY_IN_TESTS = {"B101", "B105", "B106", "B311", "B404", "B603", "B607"}
BANDIT_LOW_VALUE = {"B404", "B603"}  # import subprocess / call without shell: informational

GITLEAKS_CRITICAL = ("private-key", "aws", "stripe", "gcp", "github", "gitlab", "azure")
