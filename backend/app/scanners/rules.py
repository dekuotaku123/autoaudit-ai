"""Deterministic rule catalogue (regex/line rules).

Severity rubric (see docs/SEVERITY.md):
  critical - directly exploitable exposure with high impact and little precondition
             (live cloud/provider credential or private key committed, public data store)
  high     - well-known exploitable weakness class when attacker-influenced input reaches it
             (injection, TLS verification disabled, privileged container, wildcard IAM)
  medium   - weakness that materially reduces defence in depth (weak hashing, debug mode,
             missing security headers, container runs as root, verbose errors)
  low      - hygiene issues with limited direct impact (unpinned deps, missing healthcheck)
  info     - observations useful to an auditor; not a weakness by itself

Confidence expresses how likely the match is a true positive *as a pattern*, not
whether it is exploitable in context.
"""
from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    description: str
    severity: str
    confidence: str
    tags: tuple[str, ...]
    remediation: str
    cwe: str | None = None
    impact: str = ""
    languages: tuple[str, ...] = ()  # empty => any text file
    path_regex: str | None = None
    pattern: str | None = None
    exclude_pattern: str | None = None
    file_requires: str | None = None  # rule only applies when the file also matches this regex
    skip_comments: bool = True
    false_positive_notes: str = ""
    references: tuple[str, ...] = field(default_factory=tuple)

    def compiled(self) -> re.Pattern[str] | None:
        return _compile(self.pattern) if self.pattern else None


_cache: dict[str, re.Pattern[str]] = {}


def _compile(p: str) -> re.Pattern[str]:
    if p not in _cache:
        _cache[p] = re.compile(p)
    return _cache[p]


PY = ("python",)
JS = ("javascript", "typescript")
CODE = ("python", "javascript", "typescript", "java", "go", "ruby", "php", "csharp", "kotlin")

LINE_RULES: list[Rule] = [
    # ---------------- application security: injection -----------------
    Rule(
        "AA-APP-001", "SQL query built with string interpolation",
        "A SQL statement appears to be assembled from string formatting or concatenation and passed to a query API. "
        "If any part comes from user input this enables SQL injection.",
        "high", "medium", ("injection", "input_validation", "secure_development"),
        "Use parameterised queries / bound parameters (e.g. cursor.execute(sql, params) or an ORM query builder). "
        "Never interpolate request data into SQL text.",
        cwe="CWE-89", impact="Attackers may read, modify or delete database records or bypass authentication.",
        languages=JS + ("java", "go", "php", "ruby", "csharp"),
        pattern=r"(?i)(?:\.query|\.execute|\.exec|\.raw|\.prepare|db\.run|sequelize\.query|knex\.raw)\s*\(\s*(?:`[^`]*\$\{|['\"][^'\"]*\b(?:select|insert|update|delete)\b[^'\"]*['\"]\s*\+)",
    ),
    Rule(
        "AA-APP-002", "Command execution with dynamic input",
        "A shell command is executed with dynamically built arguments. Attacker-controlled data reaching a shell enables command injection.",
        "high", "medium", ("injection", "secure_development"),
        "Avoid invoking a shell. Pass an argument list to the process API (execFile/spawn without shell) and validate inputs against an allow-list.",
        cwe="CWE-78", impact="Arbitrary command execution on the host running the application.",
        languages=JS + ("php", "ruby"),
        pattern=r"(?:child_process\.)?\b(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|[^'\"`)\s][^)]*\+)|\b(?:shell_exec|system|passthru|popen)\s*\(\s*\$",
    ),
    Rule(
        "AA-APP-003", "Dynamic code evaluation",
        "eval()/new Function() executes strings as code. When the string contains external data this allows code injection.",
        "high", "medium", ("injection", "secure_development"),
        "Remove dynamic evaluation; use JSON.parse for data or an explicit dispatch table.",
        cwe="CWE-95", languages=JS, pattern=r"(?<![\w.])(?:eval\s*\(\s*[^'\"\s)]|new\s+Function\s*\()",
    ),
    # ---------------- cryptography / transport ------------------------
    Rule(
        "AA-APP-005", "Weak hash algorithm (MD5/SHA-1)",
        "MD5 and SHA-1 are cryptographically broken. They must not be used for passwords, signatures or integrity protection.",
        "medium", "medium", ("cryptography",),
        "Use SHA-256 or better for integrity and a dedicated password KDF (Argon2id, scrypt, bcrypt) for passwords.",
        cwe="CWE-327", languages=JS + ("java", "go", "php", "csharp", "ruby"),
        pattern=r"(?i)createHash\(\s*['\"](?:md5|sha1)['\"]|MessageDigest\.getInstance\(\s*\"(?:MD5|SHA-?1)\"|\bmd5\s*\(|\bsha1\s*\(|Digest::(?:MD5|SHA1)|md5\.New\(|sha1\.New\(",
    ),
    Rule(
        "AA-APP-007", "TLS certificate verification disabled",
        "Disabling certificate verification allows man-in-the-middle interception of traffic that is believed to be protected.",
        "high", "high", ("transport_security", "cryptography"),
        "Keep certificate verification enabled. For private CAs configure the trust store instead of disabling verification.",
        cwe="CWE-295", impact="Credentials and sensitive data in transit can be intercepted or modified.",
        pattern=r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*[=:]\s*['\"]?0|InsecureSkipVerify\s*:\s*true|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)|ssl_verify\s*[=:]\s*false|sslmode\s*=\s*disable",
        skip_comments=True,
    ),
    Rule(
        "AA-APP-012", "Cleartext HTTP endpoint",
        "A non-local endpoint is referenced over plain HTTP. Data sent to it is not protected in transit.",
        "low", "low", ("transport_security",),
        "Use https:// endpoints and enable HSTS for services you operate.",
        cwe="CWE-319", languages=CODE + ("yaml", "json", "dotenv", "config", "ini", "terraform", "properties"),
        pattern=r"['\"=\s]http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|example\.(?:com|org)|www\.w3\.org|schemas\.|xmlns|json-schema\.org|host\.docker\.internal|[\w\-]+:\d)[\w.\-]+\.[a-z]{2,}",
        false_positive_notes="Internal service-mesh traffic may legitimately use HTTP behind mTLS sidecars.",
    ),
    Rule(
        "AA-APP-013", "Non-cryptographic randomness used for a security value",
        "Math.random() is predictable and must not generate tokens, passwords, session ids or OTPs.",
        "medium", "medium", ("cryptography", "authentication"),
        "Use crypto.randomBytes / crypto.randomUUID (Node) or the secrets module (Python).",
        cwe="CWE-338", languages=JS,
        pattern=r"(?i)(?:token|secret|password|otp|nonce|session|salt|key)\w*\s*[=:]\s*[^;\n]*Math\.random\(",
    ),
    # ---------------- auth / session -----------------------------------
    Rule(
        "AA-APP-009", "JWT validation weakened",
        "JWT verification is configured to accept the 'none' algorithm, skip signature checks, or ignore expiry.",
        "high", "high", ("authentication", "session_management"),
        "Verify signatures with an explicit algorithm allow-list and keep expiry validation enabled.",
        cwe="CWE-347", languages=JS + ("java", "go", "php", "csharp", "ruby"),
        pattern=r"(?i)algorithms\s*:\s*\[\s*['\"]none['\"]|ignoreExpiration\s*:\s*true",
    ),
    Rule(
        "AA-APP-019", "Session cookie without Secure/HttpOnly",
        "Session cookies are configured without the Secure or HttpOnly attribute, exposing them to theft over HTTP or via XSS.",
        "medium", "high", ("session_management", "transport_security"),
        "Set Secure, HttpOnly and SameSite on session cookies.",
        cwe="CWE-614", pattern=r"(?i)(?:SESSION_COOKIE_SECURE|SESSION_COOKIE_HTTPONLY|CSRF_COOKIE_SECURE)\s*=\s*False|httpOnly\s*:\s*false|secure\s*:\s*false\s*[,}]",
    ),
    Rule(
        "AA-APP-008", "Permissive CORS policy",
        "CORS allows any origin. Combined with credentials this lets arbitrary websites read authenticated responses.",
        "medium", "medium", ("access_control", "configuration"),
        "Restrict allowed origins to an explicit list of trusted front-end origins.",
        cwe="CWE-942",
        pattern=r"(?i)allow_origins\s*=\s*\[\s*['\"]\*['\"]|Access-Control-Allow-Origin['\"]?\s*[,:]\s*['\"]\*|origin\s*:\s*(?:['\"]\*['\"]|true)\s*[,}]|CORS_ORIGIN_ALLOW_ALL\s*=\s*True|cors\(\s*\)",
    ),
    # ---------------- debug / error handling --------------------------
    Rule(
        "AA-APP-006", "Debug mode enabled",
        "Debug mode is enabled in application configuration. Debug pages leak stack traces, configuration and may allow code execution (e.g. Werkzeug console).",
        "medium", "high", ("debug", "configuration", "error_handling"),
        "Disable debug mode outside local development and drive it from environment-specific configuration.",
        cwe="CWE-489", languages=CODE + ("yaml", "dotenv", "ini", "config", "properties"),
        pattern=r"(?i)(?:^|[\s,(])(?:DEBUG|FLASK_DEBUG|APP_DEBUG)\s*[=:]\s*['\"]?(?:True|true|1|on)\b|\.run\([^)]*debug\s*=\s*True",
    ),
    Rule(
        "AA-APP-011", "Error details returned to the client",
        "Stack traces or raw exception messages are returned in HTTP responses, disclosing internals useful to attackers.",
        "medium", "medium", ("error_handling", "data_protection"),
        "Log the exception server-side with a correlation id and return a generic error message.",
        cwe="CWE-209", languages=JS,
        pattern=r"res\.(?:send|json|status\([^)]*\)\.(?:send|json))\(\s*(?:err|error|e)(?:\.stack|\.message)?\s*\)|res\.(?:send|json)\([^)]*\b(?:err|error)\.stack",
    ),
    Rule(
        "AA-APP-015", "Sensitive value written to logs",
        "A log statement appears to include a password, token, secret or similar sensitive value.",
        "medium", "medium", ("logging", "data_protection", "secrets"),
        "Never log credentials or tokens. Log identifiers only and rely on structured logging with field-level scrubbing.",
        cwe="CWE-532", languages=CODE,
        pattern=r"(?i)(?:console\.(?:log|info|debug|warn|error)|log(?:ger)?\.(?:info|debug|warn|warning|error|critical)|logging\.(?:info|debug|warning|error)|print|System\.out\.println|fmt\.Print\w*)\s*\([^)\n]*\b(?:password|passwd|pwd|secret|token|api_?key|ssn|credit_?card|card_?number)\b",
        exclude_pattern=r"(?i)(?:invalid|incorrect|wrong|missing|reset|expired|required|failed|length)\s+(?:password|token)|password_?(?:hash|reset)|token_?(?:type|expired)",
    ),
    # ---------------- PII ------------------------------------------------
    Rule(
        "AA-PII-001", "Possible US SSN in source",
        "A value formatted like a US Social Security Number appears in the repository.",
        "medium", "low", ("pii", "data_protection"),
        "Remove real personal data from source control; use synthetic fixtures.",
        cwe="CWE-359", pattern=r"(?i)ssn[^\n]{0,30}\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b",
    ),
    # ---------------- CI / supply chain -------------------------------
    Rule(
        "AA-CI-001", "Remote script piped into a shell",
        "A remote script is downloaded and executed without integrity verification (curl | sh).",
        "medium", "high", ("ci_cd", "change_management", "vulnerability_management"),
        "Download artifacts with pinned versions and verify checksums or signatures before execution.",
        cwe="CWE-494", pattern=r"(?:curl|wget)\s[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b",
    ),
    Rule(
        "AA-CI-002", "GitHub Actions workflow with broad write permissions",
        "The workflow grants write-all permissions to the GITHUB_TOKEN, enlarging the blast radius of a compromised step.",
        "medium", "high", ("ci_cd", "access_control"),
        "Declare least-privilege permissions per job (e.g. contents: read).",
        cwe="CWE-250", path_regex=r"^\.github/workflows/.*\.ya?ml$", pattern=r"permissions\s*:\s*write-all",
    ),
    Rule(
        "AA-CI-003", "pull_request_target workflow checks out untrusted code",
        "pull_request_target runs with repository secrets; checking out the PR head executes untrusted code with those privileges.",
        "high", "medium", ("ci_cd", "secrets", "change_management"),
        "Use the pull_request trigger for untrusted code, or never check out / run the PR head under pull_request_target.",
        cwe="CWE-829", path_regex=r"^\.github/workflows/.*\.ya?ml$",
        pattern=r"ref\s*:\s*\$\{\{\s*github\.event\.pull_request\.head\.(?:sha|ref)", file_requires=r"pull_request_target",
    ),
]

SEVERITY_RUBRIC = __doc__

CheckFn = Callable[..., list]
