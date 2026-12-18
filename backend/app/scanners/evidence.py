"""Positive evidence detectors.

These identify code/configuration that *suggests* a control is implemented
(e.g. password hashing library, audit logging, TLS/HSTS configuration). Evidence
of implementation is never treated as proof of compliance: it is reported as
"evidence_of_implementation" and still flagged for human verification where the
control is only partially assessable.
"""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class EvidenceRule:
    id: str
    tag: str
    title: str
    pattern: str
    path_regex: str | None = None
    languages: tuple[str, ...] = ()


EVIDENCE_RULES: list[EvidenceRule] = [
    EvidenceRule("EV-AUTH-001", "authentication", "Password hashing library in use",
                 r"(?i)\b(argon2|bcrypt|scrypt|passlib|generate_password_hash|check_password_hash|PasswordHasher|pbkdf2_hmac|make_password)\b"),
    EvidenceRule("EV-AUTH-002", "authentication", "Multi-factor authentication support",
                 r"(?i)\b(pyotp|speakeasy|otplib|totp|webauthn|two_factor|2fa|mfa_enabled)\b"),
    EvidenceRule("EV-AUTH-003", "authentication", "Authentication middleware/decorator",
                 r"(?i)(@login_required|@jwt_required|Depends\(\s*get_current_user|passport\.authenticate|@PreAuthorize|IsAuthenticated|requireAuth|authMiddleware)"),
    EvidenceRule("EV-AUTHZ-001", "authorization", "Role/permission checks",
                 r"(?i)(@permission_required|@roles_required|has_permission\(|require_role\(|check_permission\(|hasRole\(|@Secured|rbac|Permission\.)"),
    EvidenceRule("EV-AUTHZ-001b", "access_control", "Role/permission checks",
                 r"(?i)(@permission_required|@roles_required|has_permission\(|require_role\(|check_permission\(|hasRole\(|@Secured|\brbac\b)"),
    EvidenceRule("EV-LOG-001", "logging", "Logging framework configured",
                 r"(?i)(logging\.basicConfig|logging\.config\.dictConfig|structlog\.configure|winston\.createLogger|pino\(|log4j|logback|getLogger\()"),
    EvidenceRule("EV-LOG-002", "audit_logging", "Audit/security event logging",
                 r"(?i)\b(audit_log|auditlog|audit_event|AuditEvent|security_event|log_audit|record_audit)\b"),
    EvidenceRule("EV-MON-001", "monitoring", "Monitoring / error tracking integration",
                 r"(?i)\b(sentry_sdk|@sentry/|prometheus_client|prom-client|opentelemetry|datadog|newrelic|statsd)\b"),
    EvidenceRule("EV-MON-002", "monitoring", "Health check endpoint or probe",
                 r"(?i)(HEALTHCHECK\s|livenessProbe|readinessProbe|/healthz?\b|/health['\"])"),
    EvidenceRule("EV-TLS-001", "transport_security", "HTTPS enforcement / HSTS configured",
                 r"(?i)(Strict-Transport-Security|SECURE_SSL_REDIRECT\s*=\s*True|SECURE_HSTS_SECONDS|hsts\(|force_https|HTTPSRedirectMiddleware|ssl_certificate\s)"),
    EvidenceRule("EV-HDR-001", "security_headers", "Security headers middleware",
                 r"(?i)(helmet\(|flask_talisman|Talisman\(|Content-Security-Policy|X-Frame-Options|X-Content-Type-Options|secure_headers|SecurityMiddleware)"),
    EvidenceRule("EV-ENC-001", "encryption_at_rest", "Encryption at rest configured",
                 r"(?i)(storage_encrypted\s*=\s*true|kms_key_id|server_side_encryption_configuration|sse_algorithm|encrypted\s*=\s*true|EncryptedType|Fernet\(|AESGCM)"),
    EvidenceRule("EV-CRYPTO-001", "cryptography", "Modern cryptography library",
                 r"(?i)(from cryptography|import nacl|libsodium|crypto\.subtle|AESGCM|ChaCha20Poly1305|createCipheriv\(\s*['\"]aes-256-gcm)"),
    EvidenceRule("EV-SECRET-001", "secrets", "Secrets loaded from environment or secret manager",
                 r"(?i)(os\.environ\[|os\.getenv\(|process\.env\.|BaseSettings|secretsmanager|SecretClient|vault\.|secretKeyRef|valueFrom:)"),
    EvidenceRule("EV-VAL-001", "input_validation", "Input validation library / schema",
                 r"(?i)\b(pydantic|marshmallow|cerberus|wtforms|joi\.|zod|yup\.|class-validator|express-validator|jsonschema)\b"),
    EvidenceRule("EV-RATE-001", "rate_limiting", "Rate limiting",
                 r"(?i)\b(slowapi|flask_limiter|Limiter\(|express-rate-limit|rateLimit\(|throttle|RateLimiter)\b"),
    EvidenceRule("EV-SESS-001", "session_management", "Secure session/cookie configuration",
                 r"(?i)(SESSION_COOKIE_SECURE\s*=\s*True|httpOnly\s*:\s*true|secure\s*:\s*true|samesite|SESSION_COOKIE_HTTPONLY\s*=\s*True)"),
    EvidenceRule("EV-BACKUP-001", "backup", "Backup / retention configuration",
                 r"(?i)(backup_retention_period|point_in_time_recovery|pg_dump|snapshot_retention|BackupPolicy|velero)"),
    EvidenceRule("EV-AVAIL-001", "availability", "Redundancy / autoscaling configuration",
                 r"(?i)(replicas\s*:\s*[2-9]|multi_az\s*=\s*true|HorizontalPodAutoscaler|autoscaling|min_size\s*=\s*[2-9])"),
    EvidenceRule("EV-CI-001", "ci_cd", "Automated CI pipeline", r".", path_regex=r"^(\.github/workflows/.+\.ya?ml|\.gitlab-ci\.yml|Jenkinsfile|\.circleci/config\.yml|azure-pipelines\.yml)$"),
    EvidenceRule("EV-CI-002", "vulnerability_management", "Automated dependency update tooling", r".",
                 path_regex=r"^(\.github/dependabot\.ya?ml|renovate\.json5?|\.renovaterc(\.json)?)$"),
    EvidenceRule("EV-CI-003", "vulnerability_management", "Security scanning in CI",
                 r"(?i)\b(codeql|semgrep|bandit|trivy|snyk|gitleaks|dependency-check|npm audit|pip-audit|grype|autoaudit)\b",
                 path_regex=r"^(\.github/workflows/.+\.ya?ml|\.gitlab-ci\.yml|Jenkinsfile|\.circleci/config\.yml)$"),
    EvidenceRule("EV-CR-001", "code_review", "Code ownership / review rules", r".", path_regex=r"^(\.github/)?CODEOWNERS$|^docs/CODEOWNERS$"),
    EvidenceRule("EV-IR-001", "incident_response", "Security policy / vulnerability disclosure", r".", path_regex=r"^(\.github/)?SECURITY\.md$"),
    EvidenceRule("EV-TEST-001", "testing", "Automated test suite", r"(?i)(def test_|describe\(|it\(|@Test\b|func Test)",
                 path_regex=r"(^|/)(tests?|__tests__|spec)/|(_test\.go|\.test\.[jt]sx?|\.spec\.[jt]sx?|test_[^/]+\.py)$"),
    EvidenceRule("EV-DEP-001", "dependency", "Dependency lockfile committed", r".",
                 path_regex=r"(^|/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|Pipfile\.lock|go\.sum|uv\.lock)$"),
    EvidenceRule("EV-NET-001", "network_security", "Network policy / firewall configuration",
                 r"(?i)(kind:\s*NetworkPolicy|aws_security_group|aws_wafv2|google_compute_firewall|azurerm_network_security_group)"),
    EvidenceRule("EV-CNT-001", "container_security", "Container hardening settings",
                 r"(?i)(runAsNonRoot:\s*true|readOnlyRootFilesystem:\s*true|allowPrivilegeEscalation:\s*false|cap_drop|USER\s+[a-z][\w-]*\s*$)"),
    EvidenceRule("EV-DATA-001", "data_protection", "Data retention / deletion handling",
                 r"(?i)\b(retention_days|data_retention|purge_expired|delete_user_data|gdpr|right_to_be_forgotten|anonymi[sz]e)\b"),
    EvidenceRule("EV-ERR-001", "error_handling", "Centralised error handling",
                 r"(?i)(@app\.errorhandler|exception_handler\(|app\.use\(\s*\(?\s*err|ErrorBoundary|@ControllerAdvice)"),
]


@dataclass
class EvidenceHit:
    rule: EvidenceRule
    line: int


def find_evidence(path: str, text: str, max_per_rule: int = 2) -> list[EvidenceHit]:
    hits: list[EvidenceHit] = []
    for rule in EVIDENCE_RULES:
        if rule.path_regex and not re.search(rule.path_regex, path):
            continue
        if rule.pattern == ".":
            hits.append(EvidenceHit(rule, 1))
            continue
        rx = re.compile(rule.pattern, re.M)
        count = 0
        for m in rx.finditer(text):
            hits.append(EvidenceHit(rule, text.count("\n", 0, m.start()) + 1))
            count += 1
            if count >= max_per_rule:
                break
    return hits
