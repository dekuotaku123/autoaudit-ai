"""Pydantic request/response models for the public API."""
from __future__ import annotations

import uuid
from datetime import datetime
from typing import Generic, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

T = TypeVar("T")

TriageStatus = Literal["open", "acknowledged", "in_progress", "resolved", "false_positive", "accepted_risk", "suppressed"]
FrameworkId = Literal["soc2", "hipaa", "iso27001"]


class Page(BaseModel, Generic[T]):
    items: list[T]
    total: int
    page: int
    page_size: int


class ORM(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# ---------------- auth ----------------
class RegisterIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=10, max_length=128)
    full_name: str = Field(default="", max_length=200)
    organization: str = Field(default="", max_length=200)

    @field_validator("password")
    @classmethod
    def _strength(cls, v: str) -> str:
        classes = sum([any(c.islower() for c in v), any(c.isupper() for c in v), any(c.isdigit() for c in v),
                       any(not c.isalnum() for c in v)])
        if classes < 3:
            raise ValueError("password must contain at least three of: lowercase, uppercase, digit, symbol")
        return v


class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class UserOut(ORM):
    id: uuid.UUID
    email: str
    full_name: str
    created_at: datetime


class MeOut(BaseModel):
    user: UserOut
    organization: dict
    role: str
    github_connected: bool
    github_oauth_available: bool


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int


# ---------------- repositories ----------------
class ConnectRepoIn(BaseModel):
    url: str = Field(max_length=300)
    branch: str | None = Field(default=None, max_length=200)
    name: str | None = Field(default=None, max_length=200)
    description: str = Field(default="", max_length=500)
    source: Literal["git", "github"] = "git"


class SnapshotOut(ORM):
    id: uuid.UUID
    commit_sha: str | None
    branch: str | None
    tree_hash: str | None
    file_count: int
    total_bytes: int
    languages: dict
    status: str
    indexed: bool
    embedding_model: str | None
    created_at: datetime


class RepositoryOut(ORM):
    id: uuid.UUID
    name: str
    source_type: str
    source_url: str | None
    default_branch: str | None
    description: str
    is_demo: bool
    created_at: datetime
    updated_at: datetime
    latest_snapshot: SnapshotOut | None = None
    audit_count: int = 0
    last_audit: dict | None = None


# ---------------- audits ----------------
class CreateAuditIn(BaseModel):
    repository_id: uuid.UUID
    frameworks: list[FrameworkId] = Field(min_length=1, max_length=3)
    branch: str | None = Field(default=None, max_length=200)
    snapshot_id: uuid.UUID | None = None
    analysis_mode: Literal["auto", "deterministic"] = "auto"


class StageOut(ORM):
    name: str
    label: str
    position: int
    status: str
    attempts: int
    started_at: datetime | None
    finished_at: datetime | None
    duration_ms: int | None
    error: str | None
    detail: dict | None


class AuditOut(ORM):
    id: uuid.UUID
    repository_id: uuid.UUID
    repository_name: str | None = None
    snapshot_id: uuid.UUID | None
    frameworks: list[str]
    branch: str | None
    status: str
    progress: int
    analysis_mode: str
    llm_mode_used: str | None
    commit_sha: str | None
    error: str | None
    summary: dict | None
    cancel_requested: bool
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class AuditDetailOut(AuditOut):
    stages: list[StageOut] = []
    scanners: list[dict] = []


class FindingControlOut(BaseModel):
    control_id: str
    framework: str
    ref: str
    title: str


class FindingOut(ORM):
    id: uuid.UUID
    audit_id: uuid.UUID
    display_id: str
    fingerprint: str
    origin: str
    source: str
    sources: list[str]
    rule_id: str
    title: str
    description: str
    severity: str
    confidence: str
    status: str
    validation_status: str
    triage_status: str
    file_path: str | None
    start_line: int | None
    end_line: int | None
    evidence_snippet: str | None
    snippet_start_line: int | None
    reasoning: str
    impact: str
    remediation: str
    cwe: str | None
    tags: list[str]
    references: list[str]
    suppressed: bool
    suppression_reason: str | None
    requires_human_review: bool
    priority_score: int
    priority_tier: str
    extra: dict
    created_at: datetime
    controls: list[FindingControlOut] = []


class TriageIn(BaseModel):
    triage_status: TriageStatus
    note: str = Field(default="", max_length=2000)


class HistoryOut(ORM):
    id: uuid.UUID
    old_status: str
    new_status: str
    note: str
    user_id: uuid.UUID | None
    created_at: datetime


class MemberIn(BaseModel):
    email: EmailStr
    role: Literal["viewer", "member", "admin"] = "member"
