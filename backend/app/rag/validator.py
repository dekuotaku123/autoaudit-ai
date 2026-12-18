"""Validation of LLM output against the schema and against the repository (anti-hallucination)."""
from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, Field, ValidationError, field_validator

from app.engine.types import Citation, LLMFinding, ValidationStatus
from app.rag.prompts import EvidenceBlock

Status = Literal["potentially_non_compliant", "evidence_of_implementation", "requires_human_verification", "not_assessable"]
Sev = Literal["critical", "high", "medium", "low", "info"]
Conf = Literal["high", "medium", "low"]


class LLMFindingModel(BaseModel):
    title: str = Field(min_length=3, max_length=200)
    description: str = Field(max_length=2000)
    kind: Literal["weakness", "implementation_evidence"]
    severity: Sev
    confidence: Conf
    evidence_id: str = Field(max_length=10)
    file_path: str = Field(max_length=500)
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    quote: str = Field(max_length=400)
    reasoning: str = Field(max_length=2000)
    impact: str = Field(max_length=1000)
    remediation: str = Field(max_length=2000)

    @field_validator("end_line")
    @classmethod
    def _order(cls, v: int, info):
        start = info.data.get("start_line")
        if start is not None and v < start:
            raise ValueError("end_line before start_line")
        return v


class LLMResponseModel(BaseModel):
    control_status: Status
    summary: str = Field(max_length=3000)
    insufficient_evidence: bool
    suspected_prompt_injection: bool = False
    findings: list[LLMFindingModel] = Field(default_factory=list, max_length=10)


_ws = re.compile(r"\s+")


def _norm(s: str) -> str:
    return _ws.sub(" ", s).strip().lower()


def parse_response(data: dict) -> LLMResponseModel:
    return LLMResponseModel.model_validate(data)


def verify_finding(f: LLMFindingModel, blocks: dict[str, EvidenceBlock], file_line_counts: dict[str, int]) -> str | None:
    """Return None if the citation is verified, else the rejection reason."""
    block = blocks.get(f.evidence_id)
    if block is None:
        return f"cited evidence id {f.evidence_id!r} was not provided"
    ch = block.chunk
    if f.file_path.strip().removeprefix("./") != ch.path:
        return f"cited file {f.file_path!r} does not match evidence block file {ch.path!r}"
    total = file_line_counts.get(ch.path)
    if total is not None and f.end_line > total:
        return f"cited lines {f.start_line}-{f.end_line} exceed file length {total}"
    if f.start_line < ch.start_line or f.end_line > ch.end_line:
        return f"cited lines {f.start_line}-{f.end_line} outside evidence range {ch.start_line}-{ch.end_line}"
    quote = _norm(f.quote)
    if len(quote) < 8:
        return "quote too short to verify"
    lines = ch.content.split("\n")
    cited = "\n".join(lines[f.start_line - ch.start_line: f.end_line - ch.start_line + 1])
    if quote not in _norm(cited):
        # allow a 2-line tolerance either side for off-by-one citations, but still within the block
        lo = max(0, f.start_line - ch.start_line - 2)
        hi = min(len(lines), f.end_line - ch.start_line + 3)
        if quote not in _norm("\n".join(lines[lo:hi])):
            return "quoted text not found at the cited lines"
    return None


def validate_llm_output(data: dict, control_id: str, framework: str, blocks: list[EvidenceBlock],
                        file_line_counts: dict[str, int]) -> tuple[LLMResponseModel | None, list[LLMFinding], str | None]:
    """Returns (parsed response, findings incl. rejected ones, schema error)."""
    try:
        resp = parse_response(data)
    except ValidationError as exc:
        return None, [], f"schema validation failed: {exc.error_count()} error(s)"
    by_id = {b.id: b for b in blocks}
    out: list[LLMFinding] = []
    for f in resp.findings:
        reason = verify_finding(f, by_id, file_line_counts)
        ch = by_id[f.evidence_id].chunk if f.evidence_id in by_id else None
        snippet = None
        if reason is None and ch is not None:
            lines = ch.content.split("\n")
            snippet = "\n".join(lines[f.start_line - ch.start_line: f.end_line - ch.start_line + 1])[:1500]
        # LLM-only findings are capped: confidence at most medium, never critical; always flagged for human review.
        severity = "high" if f.severity == "critical" else f.severity
        confidence = "medium" if f.confidence == "high" else f.confidence
        status = "potentially_non_compliant" if f.kind == "weakness" else "evidence_of_implementation"
        out.append(LLMFinding(
            framework=framework, control_id=control_id, title=f.title, description=f.description,
            severity=severity if f.kind == "weakness" else "info", confidence=confidence, status=status,
            citations=[Citation(f.file_path, f.start_line, f.end_line, f.quote[:300])], reasoning=f.reasoning, impact=f.impact,
            remediation=f.remediation,
            validation_status=ValidationStatus.VERIFIED_CITATION.value if reason is None else ValidationStatus.REJECTED.value,
            snippet=snippet, rejection_reason=reason,
        ))
    return resp, out, None
