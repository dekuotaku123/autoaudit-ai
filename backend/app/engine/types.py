"""Persistence-agnostic data types shared by scanners, the compliance engine and reporting."""
from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return SEVERITY_RANK[self.value]


SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
CONFIDENCE_RANK = {"high": 2, "medium": 1, "low": 0}
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


class ComplianceStatus(str, Enum):
    POTENTIALLY_NON_COMPLIANT = "potentially_non_compliant"
    EVIDENCE_OF_IMPLEMENTATION = "evidence_of_implementation"
    REQUIRES_HUMAN_VERIFICATION = "requires_human_verification"
    NOT_ASSESSABLE = "not_assessable"


class Assessability(str, Enum):
    AUTOMATIC = "automatic"
    PARTIAL = "partial"
    HUMAN = "requires_human_evidence"
    NOT_ASSESSABLE = "not_assessable"


class ValidationStatus(str, Enum):
    DETERMINISTIC = "deterministic"          # produced by a rule/scanner; evidence read directly from file
    VERIFIED_CITATION = "verified_citation"  # LLM output whose citations were checked against the repository
    REJECTED = "rejected_unsupported"        # LLM claim discarded because evidence could not be verified
    NEEDS_REVIEW = "needs_human_review"


def max_severity(a: str, b: str) -> str:
    return a if SEVERITY_RANK.get(a, 0) >= SEVERITY_RANK.get(b, 0) else b


_ws = re.compile(r"\s+")


@dataclass
class Issue:
    """A normalised deterministic finding from any scanner."""

    rule_id: str
    source: str
    title: str
    description: str
    severity: str
    confidence: str
    file_path: str | None = None
    start_line: int | None = None
    end_line: int | None = None
    snippet: str | None = None  # ALWAYS redacted before being placed here
    tags: list[str] = field(default_factory=list)
    cwe: str | None = None
    remediation: str = ""
    impact: str = ""
    references: list[str] = field(default_factory=list)
    suppressed: bool = False
    suppression_reason: str | None = None
    sources: list[str] = field(default_factory=list)
    related_rule_ids: list[str] = field(default_factory=list)
    extra: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.severity not in SEVERITY_RANK:
            raise ValueError(f"invalid severity {self.severity}")
        if self.confidence not in CONFIDENCE_RANK:
            raise ValueError(f"invalid confidence {self.confidence}")
        if not self.sources:
            self.sources = [self.source]
        if self.end_line is None and self.start_line is not None:
            self.end_line = self.start_line

    @property
    def fingerprint(self) -> str:
        # Stable across snippet filling; survives line shifts when the flagged line's content is unchanged.
        anchor = self.extra.get("line_key") or self.start_line
        key = f"{self.rule_id}|{self.file_path or ''}|{anchor}|{self.extra.get('advisory', '')}"
        return hashlib.sha256(key.encode()).hexdigest()[:32]

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["fingerprint"] = self.fingerprint
        return d


@dataclass
class Evidence:
    """Positive evidence that a control may be implemented (never proof of compliance)."""

    rule_id: str
    tag: str
    title: str
    file_path: str
    start_line: int
    end_line: int
    snippet: str  # redacted

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScannerRun:
    scanner: str
    status: str  # completed | failed | skipped | timeout
    version: str | None = None
    issue_count: int = 0
    duration_ms: int = 0
    error: str | None = None
    detail: dict[str, Any] = field(default_factory=dict)


@dataclass
class Chunk:
    path: str
    start_line: int
    end_line: int
    kind: str  # function | class | module | config | block | dependency_manifest
    language: str | None
    symbol: str | None
    content: str  # redacted
    file_sha256: str | None
    tags: list[str] = field(default_factory=list)
    injection_suspected: bool = False
    embedding: list[float] | None = None
    embedding_model: str | None = None
    id: str | None = None


@dataclass
class Citation:
    file_path: str
    start_line: int
    end_line: int
    quote: str


@dataclass
class ControlAssessment:
    control_id: str
    framework: str
    status: str
    rationale: str
    assessed_by: str  # deterministic | llm | deterministic+llm
    issue_fingerprints: list[str] = field(default_factory=list)
    evidence: list[dict[str, Any]] = field(default_factory=list)
    llm_validation: str | None = None
    confidence: str = "medium"


@dataclass
class LLMFinding:
    framework: str
    control_id: str
    title: str
    description: str
    severity: str
    confidence: str
    status: str
    citations: list[Citation]
    reasoning: str
    impact: str
    remediation: str
    validation_status: str
    snippet: str | None = None
    rejection_reason: str | None = None

    @property
    def fingerprint(self) -> str:
        c = self.citations[0] if self.citations else None
        key = f"llm|{self.control_id}|{self.title.lower()}|{c.file_path if c else ''}|{c.start_line if c else ''}"
        return hashlib.sha256(key.encode()).hexdigest()[:32]
