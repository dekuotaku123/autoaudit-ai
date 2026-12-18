"""Deterministic secret and PII patterns.

One pattern catalogue is shared by:
  * the redaction engine (before anything reaches the LLM, embeddings, the DB or reports),
  * the custom secret-detection rules (deterministic findings), and
  * the log scrubber.

Each pattern names the capture group that holds the *sensitive value*; only that
group is replaced, which preserves the surrounding structure (variable names,
URL scheme/host, key names) that the compliance analysis needs.

Limitations: regular expressions cannot detect every secret format (e.g. custom
tokens without a recognisable prefix assigned to innocuous variable names).
Gitleaks runs alongside these patterns and any exact values it reports are also
redacted. See docs/REDACTION.md.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass, field


@dataclass(frozen=True)
class SecretPattern:
    id: str
    name: str
    category: str  # "secret" | "pii"
    regex: re.Pattern[str]
    value_group: int = 0
    severity: str = "high"
    confidence: str = "high"
    rule_id: str | None = None  # deterministic rule emitted when matched in a repository
    keywords: tuple[str, ...] = field(default_factory=tuple)  # cheap pre-filter


def _c(p: str, flags: int = 0) -> re.Pattern[str]:
    return re.compile(p, flags)


_SECRET_NAME = (
    r"(?:password|passwd|pwd|passphrase|secret|api[_\-]?key|apikey|access[_\-]?key|auth[_\-]?token|"
    r"access[_\-]?token|refresh[_\-]?token|bearer|private[_\-]?key|client[_\-]?secret|signing[_\-]?key|"
    r"encryption[_\-]?key|credentials?|token)"
)

PATTERNS: list[SecretPattern] = [
    SecretPattern(
        "private_key", "Private key block", "secret",
        _c(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----[\s\S]{16,}?-----END (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----"),
        0, "critical", "high", "AA-SEC-002", ("PRIVATE KEY",),
    ),
    SecretPattern(
        "aws_access_key_id", "AWS access key ID", "secret",
        _c(r"\b((?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16})\b"), 1, "critical", "high", "AA-SEC-001",
        ("AKIA", "ASIA", "ABIA", "ACCA"),
    ),
    SecretPattern(
        "aws_secret_access_key", "AWS secret access key", "secret",
        _c(r"(?i)aws[\w\-]{0,25}(?:secret|private)[\w\-]{0,25}['\"]?\s*(?:=|:|=>)\s*['\"]?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])"),
        1, "critical", "high", "AA-SEC-001", ("aws", "AWS"),
    ),
    SecretPattern(
        "github_token", "GitHub token", "secret",
        _c(r"\b((?:gh[pousr]_[A-Za-z0-9]{36,255})|(?:github_pat_[A-Za-z0-9_]{22,255}))\b"), 1, "critical", "high", "AA-SEC-003",
        ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"),
    ),
    SecretPattern(
        "google_api_key", "Google API key", "secret",
        _c(r"\b(AIza[0-9A-Za-z\-_]{35})(?![0-9A-Za-z\-_])"), 1, "high", "high", "AA-SEC-004", ("AIza",),
    ),
    SecretPattern(
        "slack_token", "Slack token", "secret",
        _c(r"\b(xox[baprse]-[A-Za-z0-9\-]{10,})\b"), 1, "high", "high", "AA-SEC-005", ("xox",),
    ),
    SecretPattern(
        "slack_webhook", "Slack webhook URL", "secret",
        _c(r"https://hooks\.slack\.com/services/([A-Za-z0-9_/]{20,})"), 1, "medium", "high", "AA-SEC-005", ("hooks.slack.com",),
    ),
    SecretPattern(
        "stripe_key", "Stripe secret key", "secret",
        _c(r"\b((?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,})\b"), 1, "critical", "high", "AA-SEC-006", ("sk_", "rk_"),
    ),
    SecretPattern(
        "llm_api_key", "LLM provider API key", "secret",
        _c(r"\b(sk-(?:proj-|ant-(?:api\d\d-)?)?[A-Za-z0-9_\-]{32,})\b"), 1, "high", "medium", "AA-SEC-010", ("sk-",),
    ),
    SecretPattern(
        "sendgrid_key", "SendGrid API key", "secret",
        _c(r"\b(SG\.[\w\-]{22}\.[\w\-]{43})\b"), 1, "high", "high", "AA-SEC-010", ("SG.",),
    ),
    SecretPattern(
        "npm_token", "npm access token", "secret",
        _c(r"\b(npm_[A-Za-z0-9]{36})\b"), 1, "high", "high", "AA-SEC-010", ("npm_",),
    ),
    SecretPattern(
        "azure_storage_key", "Azure storage account key", "secret",
        _c(r"AccountKey=([A-Za-z0-9+/=]{60,100})"), 1, "critical", "high", "AA-SEC-010", ("AccountKey=",),
    ),
    SecretPattern(
        "jwt", "JSON Web Token", "secret",
        _c(r"\b(eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,})\b"), 1, "medium", "medium", "AA-SEC-010", ("eyJ",),
    ),
    SecretPattern(
        "url_credentials", "Credentials embedded in a connection URL", "secret",
        _c(r"(?i)\b[a-z][a-z0-9+.\-]{1,20}://[^\s:/@'\"]{1,64}:([^\s@/'\"]{3,128})@[^\s'\"]+"),
        1, "high", "high", "AA-SEC-008", ("://",),
    ),
    SecretPattern(
        "secret_assignment", "Hard-coded secret assigned to a sensitive name", "secret",
        _c(
            r"(?i)([\w.\-]*" + _SECRET_NAME + r"[\w.\-]*)['\"]?\]?\s*(?:=|:=|:|=>)\s*(?:[rbuf]{0,2})(['\"`])([^'\"`\s]{4,256})\2"
        ),
        3, "high", "medium", "AA-SEC-007",
    ),
    SecretPattern(
        "secret_env_assignment", "Secret value in environment/config file", "secret",
        _c(
            r"(?im)^\s*(?:export\s+|-\s+)?([A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|APIKEY|PRIVATE_KEY|ACCESS_KEY|CLIENT_SECRET)[A-Z0-9_]*)\s*[=:]\s*(?!['\"])([^\s'\"#$]{4,256})\s*$"
        ),
        2, "high", "medium", "AA-SEC-007",
    ),
    # --- personal information (redacted, reported only when clearly structured) ---
    SecretPattern(
        "email", "Email address", "pii",
        _c(r"\b([A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,190}\.[A-Za-z]{2,24})\b"), 1, "info", "medium", None, ("@",),
    ),
    SecretPattern(
        "us_ssn", "US Social Security number", "pii",
        _c(r"\b(?!000|666|9\d\d)(\d{3})-(?!00)\d{2}-(?!0000)\d{4}\b"), 0, "medium", "low", "AA-PII-001", ("-",),
    ),
    SecretPattern(
        "payment_card", "Payment card number", "pii",
        _c(r"\b(?:\d[ \-]?){13,19}\b"), 0, "medium", "low", "AA-PII-002",
    ),
]

PATTERNS_BY_ID = {p.id: p for p in PATTERNS}

# Values that are obviously placeholders. They are still redacted (cheap and safe)
# but do not generate "hard-coded secret" findings.
_PLACEHOLDER_RE = re.compile(
    r"(?i)^(?:\$\{?[\w.\-]+\}?|%\(?[\w]+\)?s?|<[^>]+>|\{\{.*\}\}|x{3,}|\*{3,}|\.{3,}|"
    r"(?:your|my|enter|insert|replace|example|sample|dummy|fake|placeholder|changeme_in_env)[\w\-]*|"
    r"none|null|nil|true|false|undefined|redacted|todo|tbd|env|string|password|secret|token|"
    r"process\.env\.[\w]+|os\.environ.*|getenv.*|settings\.[\w.]+|config\.[\w.]+)$"
)


def is_placeholder(value: str) -> bool:
    v = value.strip()
    if _PLACEHOLDER_RE.match(v):
        return True
    if v.startswith("[REDACTED"):
        return True
    return False


def luhn_ok(digits: str) -> bool:
    nums = [int(c) for c in digits if c.isdigit()]
    if not 13 <= len(nums) <= 19:
        return False
    total, parity = 0, len(nums) % 2
    for i, n in enumerate(nums):
        if i % 2 == parity:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    freq: dict[str, int] = {}
    for ch in value:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(value)
    return -sum(c / n * math.log2(c / n) for c in freq.values())


def validate_match(pattern: SecretPattern, value: str) -> bool:
    """Extra validation for noisy patterns."""
    if pattern.id == "payment_card":
        digits = re.sub(r"\D", "", value)
        if len(set(digits)) <= 1:
            return False
        return luhn_ok(digits)
    if pattern.id == "email":
        lower = value.lower()
        return not lower.endswith((".png", ".jpg", ".svg", ".gif", ".webp"))
    if pattern.id == "url_credentials":
        return not is_placeholder(value) and not value.startswith("$")
    return True


def scrub_text(text: str) -> str:
    """Fast secret-only scrub used by the log filter (no PII, no stable ids)."""
    if not text:
        return text
    out = text
    for p in PATTERNS:
        if p.category != "secret":
            continue
        if p.keywords and not any(k in out for k in p.keywords):
            continue

        def _sub(m: re.Match[str], p: SecretPattern = p) -> str:
            g = p.value_group
            whole = m.group(0)
            if g == 0:
                return f"[REDACTED:{p.id}]"
            s, e = m.start(g) - m.start(0), m.end(g) - m.start(0)
            return whole[:s] + f"[REDACTED:{p.id}]" + whole[e:]

        out = p.regex.sub(_sub, out)
    return out
