"""Server-side audit execution: wires the engine to PostgreSQL, the workspace and the job queue."""
from __future__ import annotations

import logging
import shutil
import time
import uuid
from urllib.parse import urlsplit
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import delete, select, update

from app.core.config import get_settings
from app.core.db import session_scope
from app.core.security import decrypt_str
from app.engine.pipeline import STAGES, AuditContext, run_pipeline
from app.indexing.pg_store import PgVectorStore
from app.ingestion.git_fetch import clone_repository
from app.ingestion.inventory import build_inventory, read_git_head_sha
from app.ingestion.zip_safe import ZipLimits, safe_extract
from app.models import (
    Audit, AuditStage, ControlAssessmentRow, Finding, FindingControl, GitHubConnection, Report, Repository,
    RepositoryFile, RepositorySnapshot, ScannerResult,
)

log = logging.getLogger(__name__)
TERMINAL = {"completed", "completed_with_errors", "failed", "cancelled"}


def _now() -> datetime:
    return datetime.now(timezone.utc)


class DbReporter:
    def __init__(self, audit_id: uuid.UUID) -> None:
        self.audit_id = audit_id

    def stage_update(self, name, status, *, attempts=0, duration_ms=None, detail=None, error=None):  # noqa: ANN001
        values: dict = {"status": status}
        if status == "running":
            values["started_at"] = _now()
        if status in ("completed", "failed", "skipped", "cancelled"):
            values["finished_at"] = _now()
        if attempts:
            values["attempts"] = attempts
        if duration_ms is not None:
            values["duration_ms"] = duration_ms
        if detail is not None:
            values["detail"] = detail
        if error is not None:
            values["error"] = error[:2000]
        with session_scope() as db:
            db.execute(update(AuditStage).where(AuditStage.audit_id == self.audit_id, AuditStage.name == name).values(**values))

    def progress(self, pct):  # noqa: ANN001
        with session_scope() as db:
            db.execute(update(Audit).where(Audit.id == self.audit_id).values(progress=min(100, max(0, int(pct)))))


def create_stage_rows(db, audit: Audit) -> None:
    for pos, st in enumerate(STAGES):
        db.add(AuditStage(audit_id=audit.id, name=st.name, label=st.label, position=pos, status="pending"))


class _CancelPoller:
    def __init__(self, audit_id: uuid.UUID, interval: float = 2.0) -> None:
        self.audit_id = audit_id
        self.interval = interval
        self.last = 0.0
        self.value = False

    def __call__(self) -> bool:
        if self.value:
            return True
        now = time.monotonic()
        if now - self.last >= self.interval:
            self.last = now
            with session_scope() as db:
                self.value = bool(db.execute(select(Audit.cancel_requested).where(Audit.id == self.audit_id)).scalar_one_or_none())
        return self.value


def _github_token(db, user_id) -> str | None:
    if user_id is None:
        return None
    conn = db.execute(select(GitHubConnection).where(GitHubConnection.user_id == user_id)).scalar_one_or_none()
    return decrypt_str(conn.token_encrypted) if conn else None


def execute_audit(audit_id: uuid.UUID | str) -> str:
    settings = get_settings()
    audit_id = uuid.UUID(str(audit_id))
    with session_scope() as db:
        audit = db.get(Audit, audit_id)
        if audit is None:
            log.warning("audit %s not found", audit_id)
            return "missing"
        if audit.status in TERMINAL:
            return audit.status  # idempotent: never re-run a finished audit
        if audit.cancel_requested:
            audit.status = "cancelled"
            audit.finished_at = _now()
            db.execute(update(AuditStage).where(AuditStage.audit_id == audit_id).values(status="cancelled"))
            return "cancelled"
        # a redelivered task (worker crash) restarts cleanly
        db.execute(delete(Finding).where(Finding.audit_id == audit_id))
        db.execute(delete(ControlAssessmentRow).where(ControlAssessmentRow.audit_id == audit_id))
        db.execute(delete(ScannerResult).where(ScannerResult.audit_id == audit_id))
        db.execute(delete(Report).where(Report.audit_id == audit_id))
        db.execute(update(AuditStage).where(AuditStage.audit_id == audit_id).values(status="pending", attempts=0, error=None,
                                                                                  detail=None, started_at=None, finished_at=None))
        audit.status = "running"
        audit.started_at = _now()
        audit.progress = 0
        repo = db.get(Repository, audit.repository_id)
        frameworks = list(audit.frameworks)
        use_llm = audit.analysis_mode != "deterministic"
        repo_info = {"id": repo.id, "name": repo.name, "source_type": repo.source_type, "source_url": repo.source_url,
                     "default_branch": repo.default_branch}
        snapshot_id = audit.snapshot_id
        branch = audit.branch or repo.default_branch
        # defence in depth: the GitHub OAuth token is only ever sent to github.com
        is_github_host = (urlsplit(repo.source_url or "").hostname or "").lower().rstrip(".") == "github.com"
        token = _github_token(db, audit.requested_by) if repo.source_type == "github" and is_github_host else None

    workdir = Path(settings.workspace_dir) / str(audit_id)
    src_dir = workdir / "src"

    def ingest(ctx: AuditContext) -> dict:
        nonlocal snapshot_id
        if workdir.exists():
            shutil.rmtree(workdir, ignore_errors=True)
        workdir.mkdir(parents=True, exist_ok=True)
        detail: dict = {"source_type": repo_info["source_type"]}
        commit = None
        if repo_info["source_type"] == "zip":
            with session_scope() as db:
                snap = db.get(RepositorySnapshot, snapshot_id)
                upload_path = snap.upload_path
            limits = ZipLimits(max_files=settings.max_file_count, max_total_bytes=settings.max_uncompressed_mb * 1024 * 1024,
                               max_entry_bytes=settings.max_uncompressed_mb * 1024 * 1024, max_ratio=settings.max_compression_ratio)
            rep = safe_extract(upload_path, src_dir, limits)
            commit = read_git_head_sha(src_dir)
            shutil.rmtree(src_dir / ".git", ignore_errors=True)
            detail.update({"files_extracted": rep.files_written, "bytes": rep.bytes_written, "skipped_entries": len(rep.skipped),
                           "stripped_prefix": rep.stripped_prefix})
        else:
            res = clone_repository(repo_info["source_url"], src_dir, branch, token)
            commit = res.commit_sha
            ctx.branch = res.branch
            detail.update({"commit_sha": commit, "branch": res.branch})
        inv = build_inventory(src_dir, settings.max_file_size_kb, settings.max_file_count)
        ctx.inventory = inv
        ctx.root = str(src_dir)
        commit = commit or f"tree:{inv.tree_hash[:12]}"
        ctx.commit_sha = commit
        with session_scope() as db:
            if snapshot_id is None:
                snap = RepositorySnapshot(repository_id=repo_info["id"], branch=ctx.branch, status="pending")
                db.add(snap)
                db.flush()
                snapshot_id = snap.id
                db.execute(update(Audit).where(Audit.id == audit_id).values(snapshot_id=snapshot_id))
            snap = db.get(RepositorySnapshot, snapshot_id)
            snap.commit_sha = commit
            snap.branch = ctx.branch or snap.branch
            snap.tree_hash = inv.tree_hash
            snap.file_count = len(inv.files)
            snap.total_bytes = sum(f.size for f in inv.files)
            snap.languages = inv.languages
            snap.status = "ready"
            db.execute(delete(RepositoryFile).where(RepositoryFile.snapshot_id == snapshot_id))
            db.add_all([RepositoryFile(snapshot_id=snapshot_id, path=f.path[:1000], language=f.language, size_bytes=f.size,
                                       sha256=f.sha256, line_count=f.line_count, is_binary=f.is_binary, sensitive=f.sensitive,
                                       excluded_reason=f.excluded_reason) for f in inv.files])
            db.execute(update(Audit).where(Audit.id == audit_id).values(commit_sha=commit))
        ctx.vector_store = PgVectorStore(snapshot_id, repo_info["id"])
        detail["commit_sha"] = commit
        return detail

    ctx = AuditContext(
        frameworks=frameworks, audit_id=str(audit_id), repository_name=repo_info["name"], branch=branch, settings=settings,
        reporter=DbReporter(audit_id), use_llm=use_llm, cancel_check=_CancelPoller(audit_id), ingest_fn=ingest,
    )
    final = "failed"
    error = None
    try:
        final = run_pipeline(ctx)
    except Exception as exc:  # noqa: BLE001 - never leave an audit stuck in "running"
        log.exception("audit %s crashed", audit_id)
        error = f"{type(exc).__name__}: {str(exc)[:500]}"
        final = "failed"
    try:
        _persist(audit_id, ctx, final, error)
    finally:
        if not settings.retain_workspaces:
            shutil.rmtree(workdir, ignore_errors=True)
    return final


def _persist(audit_id: uuid.UUID, ctx: AuditContext, final: str, error: str | None) -> None:
    with session_scope() as db:
        audit = db.get(Audit, audit_id)
        audit.status = final
        audit.finished_at = _now()
        audit.llm_mode_used = ctx.llm_meta.get("mode") if ctx.llm_meta else None
        if final in ("completed", "completed_with_errors"):
            audit.progress = 100
        failed = [n for n, s in ctx.stage_status.items() if s == "failed"]
        if error or failed:
            audit.error = error or f"stage(s) failed: {', '.join(failed)}"
        for r in ctx.scanner_runs:
            db.add(ScannerResult(audit_id=audit_id, scanner=r.scanner, status=r.status, version=(r.version or "")[:100],
                                 issue_count=r.issue_count, duration_ms=r.duration_ms, error=r.error))
        if ctx.report is None:
            return
        ctx.report["audit"]["id"] = str(audit_id)
        ctx.report["audit"]["status"] = final
        report = ctx.report
        for f in report["findings"]:
            row = Finding(
                audit_id=audit_id, org_id=audit.org_id, display_id=f["id"], fingerprint=f["fingerprint"], origin=f["origin"],
                source=f["source"], sources=f["sources"], rule_id=f["rule_id"][:100], title=f["title"][:300],
                description=f["description"], severity=f["severity"], confidence=f["confidence"], status=f["status"],
                validation_status=f["validation_status"], file_path=f["file_path"], start_line=f["start_line"],
                end_line=f["end_line"], evidence_snippet=f["evidence_snippet"], snippet_start_line=f.get("snippet_start_line"),
                reasoning=f["reasoning"] or "", impact=f["impact"] or "", remediation=f["remediation"] or "", cwe=f["cwe"],
                tags=f["tags"], references=f["references"], suppressed=f["suppressed"], suppression_reason=f["suppression_reason"],
                requires_human_review=f["requires_human_review"], priority_score=f["priority_score"], priority_tier=f["priority_tier"],
                extra=f["extra"], triage_status="suppressed" if f["suppressed"] else "open",
            )
            row.controls = [FindingControl(control_id=c["control_id"], framework_id=c["framework"]) for c in f["controls"]]
            db.add(row)
            db.flush()
            f["db_id"] = str(row.id)
        for a in report["control_assessments"]:
            db.add(ControlAssessmentRow(
                audit_id=audit_id, control_id=a["control_id"], framework_id=a["framework"], status=a["status"],
                rationale=a["rationale"], assessed_by=a["assessed_by"], confidence=a["confidence"], llm_validation=a["llm_validation"],
                finding_display_ids=a["finding_ids"], evidence=a["evidence"], retrieved_context=a["retrieved_context"],
            ))
        db.add(Report(audit_id=audit_id, schema_version=report["schema_version"], content=report))
        es = report["executive_summary"]
        audit.summary = {
            "total_findings": es["total_findings"], "by_severity": es["by_severity"],
            "suppressed_or_rejected": es["suppressed_or_rejected"], "requires_human_review": es["requires_human_review"],
            "frameworks": {fw["id"]: {k: fw["coverage"].get(k) for k in ("total_controls", "potentially_non_compliant",
                                                                          "evidence_of_implementation", "requires_human_verification",
                                                                          "status_not_assessable", "automated_coverage_pct", "evidence_coverage_pct")}
                           for fw in report["frameworks"]},
            "analysis_mode": report["audit"]["analysis_mode"], "security_events": len(report["security_events"]),
        }
        if audit.snapshot_id and ctx.chunks:
            snap = db.get(RepositorySnapshot, audit.snapshot_id)
            snap.indexed = True
            snap.embedding_model = ctx.chunks[0].embedding_model
            indexed_paths = {c.path for c in ctx.chunks}
            db.execute(update(RepositoryFile).where(RepositoryFile.snapshot_id == audit.snapshot_id,
                                                    RepositoryFile.path.in_(indexed_paths)).values(indexed=True))
