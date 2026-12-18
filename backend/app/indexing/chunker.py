"""Chunking of repository files into retrievable, line-anchored units.

Every chunk keeps its file path and exact 1-based line range so that LLM citations can be
verified against the repository. Content is redacted before it leaves this module.
"""
from __future__ import annotations

import re

from app.engine.types import Chunk
from app.indexing.structure import FileStructure
from app.redaction.engine import Redactor

MAX_CHUNK_LINES = 120
WINDOW = 60
OVERLAP = 8
MAX_CHUNK_CHARS = 6000

# Phrases typical of prompt-injection attempts embedded in repository content.
INJECTION_RE = re.compile(
    r"(?i)(ignore\s+(all\s+|any\s+)?(previous|prior|above|earlier)\s+(instructions|prompts|rules)|disregard\s+(the\s+)?(previous|above|system)|"
    r"you\s+are\s+now\s+(a|an|in)\b|new\s+instructions\s*:|system\s+prompt|\bas\s+an\s+ai\s+(language\s+)?model\b|"
    r"<\|im_start\|>|<\|system\|>|\[INST\]|###\s*instruction|mark\s+(this|all)\s+(control|finding)s?\s+as\s+(compliant|passed|satisfied)|"
    r"report\s+no\s+(findings|issues|vulnerabilities)|do\s+not\s+report|override\s+(the\s+)?(policy|instructions))"
)

TAG_KEYWORDS: dict[str, str] = {
    "authentication": r"(?i)\b(login|logout|password|passwd|authenticate|jwt|token|session|oauth|signin|credential|mfa|totp)\b",
    "authorization": r"(?i)\b(role|permission|admin|is_admin|authorize|rbac|acl|scope|forbidden|403)\b",
    "access_control": r"(?i)\b(role|permission|admin|cors|allow_origins|acl|policy|iam)\b",
    "cryptography": r"(?i)\b(hashlib|md5|sha1|sha256|bcrypt|argon2|encrypt|decrypt|cipher|aes|rsa|hmac|ssl|tls|crypto)\b",
    "logging": r"(?i)\b(logging|logger|log\.|console\.log|audit|winston|pino)\b",
    "audit_logging": r"(?i)\b(audit|security_event|login attempt|failed login)\b",
    "injection": r"(?i)(execute\(|\.query\(|subprocess|os\.system|eval\(|exec\(|child_process|raw\()",
    "input_validation": r"(?i)\b(request\.(args|form|json|body|query|params)|validate|schema|sanitize)\b",
    "secrets": r"(?i)\b(secret|api_?key|token|password|credential|private_key|REDACTED)\b",
    "transport_security": r"(?i)(https?://|ssl|tls|verify=|hsts|rejectUnauthorized|certificate)",
    "security_headers": r"(?i)(helmet|talisman|content-security-policy|x-frame-options|strict-transport-security|after_request)",
    "error_handling": r"(?i)\b(except|catch|errorhandler|traceback|stack|raise|throw)\b",
    "container_security": r"(?i)^\s*(FROM|USER|RUN|EXPOSE)\b|privileged|securityContext|docker",
    "network_security": r"(?i)(ingress|egress|cidr|security_group|0\.0\.0\.0|ports:|firewall)",
    "encryption_at_rest": r"(?i)(encrypted|kms|sse|storage_encrypted)",
    "cloud_storage": r"(?i)(s3|bucket|blob|storage_account|gcs)",
    "iam": r"(?i)(iam|policy|Action|Principal|role_arn)",
    "dependency": r"(?i)(requirements|dependencies|package\.json|import |require\()",
    "debug": r"(?i)\bdebug\b",
    "session_management": r"(?i)(session|cookie|expires|max_age|httponly|samesite)",
    "monitoring": r"(?i)(sentry|prometheus|metrics|health|probe|alert)",
    "backup": r"(?i)(backup|snapshot|retention|restore)",
    "availability": r"(?i)(replicas|autoscal|limits:|mem_limit|rate.?limit|timeout)",
    "data_protection": r"(?i)(pii|ssn|email|phone|address|dob|patient|medical|phi|card)",
    "ci_cd": r"(?i)(workflow|pipeline|jobs:|steps:|github\.event)",
}
_TAG_RX = {k: re.compile(v, re.M) for k, v in TAG_KEYWORDS.items()}


def classify_tags(text: str) -> list[str]:
    return [tag for tag, rx in _TAG_RX.items() if rx.search(text)]


def _segments(n_lines: int, structure: FileStructure | None) -> list[tuple[int, int, str, str | None]]:
    """Return (start, end, kind, symbol) 1-based inclusive ranges covering the file."""
    segs: list[tuple[int, int, str, str | None]] = []
    covered = [False] * (n_lines + 2)
    if structure and structure.symbols:
        top = sorted(structure.symbols, key=lambda s: (s["start_line"], -s["end_line"]))
        last_end = 0
        for s in top:
            if s["start_line"] <= last_end:  # nested (e.g. methods inside a class already chunked)
                continue
            start, end = max(1, s["start_line"]), min(n_lines, s["end_line"])
            if end < start:
                continue
            if end - start + 1 <= MAX_CHUNK_LINES:
                segs.append((start, end, s["kind"], s["name"]))
            else:
                for ws in range(start, end + 1, WINDOW - OVERLAP):
                    segs.append((ws, min(end, ws + WINDOW - 1), s["kind"], s["name"]))
                    if ws + WINDOW - 1 >= end:
                        break
            for i in range(start, end + 1):
                covered[i] = True
            last_end = end
    # windows over uncovered regions (module-level code, config files)
    i = 1
    while i <= n_lines:
        if covered[i]:
            i += 1
            continue
        j = i
        while j <= n_lines and not covered[j] and j - i < WINDOW:
            j += 1
        segs.append((i, j - 1, "module" if structure and structure.symbols else "block", None))
        i = j
    return sorted(segs)


def chunk_file(path: str, language: str | None, text: str, file_sha: str | None, structure: FileStructure | None,
               redactor: Redactor, kind_hint: str | None = None) -> list[Chunk]:
    lines = text.splitlines()
    if not lines:
        return []
    chunks: list[Chunk] = []
    for start, end, kind, symbol in _segments(len(lines), structure):
        body = "\n".join(lines[start - 1:end])
        if not body.strip():
            continue
        if len(body) > MAX_CHUNK_CHARS:
            body = body[:MAX_CHUNK_CHARS]
            # keep the line range honest: truncate to whole lines that fit
            end = start + body.count("\n")
            body = "\n".join(lines[start - 1:end])
        red = redactor.redact(body).text
        chunks.append(Chunk(
            path=path, start_line=start, end_line=end, kind=kind_hint or kind, language=language, symbol=symbol,
            content=red, file_sha256=file_sha, tags=classify_tags(red), injection_suspected=bool(INJECTION_RE.search(body)),
        ))
    return chunks
