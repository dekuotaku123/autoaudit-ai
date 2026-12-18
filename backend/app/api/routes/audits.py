from __future__ import annotations

import threading
import uuid
from typing import Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response, status
from fastapi.responses import HTMLResponse
from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import Session, selectinload

from app.api.deps import Principal, get_principal, rate_limit, record_event, require_role
from app.api.routes.repositories import get_repo
from app.core.config import get_settings
from app.core.db import get_db
from app.models import (
    Audit, AuditStage, ComplianceControl, ControlAssessmentRow, Finding, FindingControl, FindingStatusHistory, Report,
    RepositorySnapshot, ScannerResult,
)
from app.reporting.builder import compare_reports, summarise
from app.reporting.exporters import to_html, to_json, to_pdf
from app.schemas import AuditDetailOut, AuditOut, CreateAuditIn, FindingOut, HistoryOut, Page, StageOut, TriageIn
from app.services.audit_runner import TERMINAL, create_stage_rows

router = APIRouter(tags=["audits"])
MAX_ACTIVE_AUDITS_PER_ORG = 3
SEV_ORDER = case({"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}, value=Finding.severity)


def enqueue(audit_id: uuid.UUID) -> str:
    if get_settings().app_env == "test":
        from app.services.audit_runner import execute_audit

        t = threading.Thread(target=execute_audit, args=(audit_id,), daemon=True)
        t.start()
        return "inline"
    from app.workers.tasks import run_audit

    return run_audit.apply_async(args=[str(audit_id)], task_id=f"audit-{audit_id}").id


def get_audit(db: Session, audit_id: uuid.UUID, p: Principal) -> Audit:
    a = db.execute(select(Audit).where(Audit.id == audit_id, Audit.org_id == p.org_id)).scalar_one_or_none()
    if a is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "audit not found")
    return a


def _audit_out(a: Audit) -> AuditOut:
    out = AuditOut.model_validate(a)
    out.repository_name = a.repository.name if a.repository else None
    return out


@router.post("/api/audits", response_model=AuditOut, status_code=201,
             dependencies=[Depends(rate_limit("audit_create", "rate_limit_upload_per_hour", period=3600, per="user"))])
def create_audit(body: CreateAuditIn, request: Request, idempotency_key: str | None = Header(default=None, max_length=100),
                 p: Principal = Depends(require_role("member")), db: Session = Depends(get_db)):
    repo = get_repo(db, body.repository_id, p)
    if idempotency_key:
        existing = db.execute(select(Audit).where(Audit.org_id == p.org_id, Audit.idempotency_key == idempotency_key)).scalar_one_or_none()
        if existing:
            return _audit_out(existing)
    active = db.execute(select(func.count()).select_from(Audit).where(Audit.org_id == p.org_id, Audit.status.in_(["queued", "running"]))).scalar_one()
    if active >= MAX_ACTIVE_AUDITS_PER_ORG:
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, f"at most {MAX_ACTIVE_AUDITS_PER_ORG} audits may run concurrently")
    snapshot_id = None
    if repo.source_type == "zip":
        q = select(RepositorySnapshot).where(RepositorySnapshot.repository_id == repo.id, RepositorySnapshot.upload_path.is_not(None))
        if body.snapshot_id:
            q = q.where(RepositorySnapshot.id == body.snapshot_id)
        snap = db.execute(q.order_by(RepositorySnapshot.created_at.desc()).limit(1)).scalar_one_or_none()
        if snap is None:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "no uploaded snapshot available for this repository")
        snapshot_id = snap.id
    audit = Audit(org_id=p.org_id, repository_id=repo.id, snapshot_id=snapshot_id, requested_by=p.user.id,
                  frameworks=sorted(set(body.frameworks)), branch=body.branch or repo.default_branch, status="queued",
                  analysis_mode=body.analysis_mode, idempotency_key=idempotency_key)
    db.add(audit)
    db.flush()
    create_stage_rows(db, audit)
    record_event(db, request, "audit.create", p, "audit", str(audit.id), {"repository_id": str(repo.id), "frameworks": audit.frameworks})
    db.commit()
    try:
        audit.task_id = enqueue(audit.id)
    except Exception as exc:  # noqa: BLE001 - broker down
        import logging

        logging.getLogger(__name__).error("enqueue failed for audit %s: %s", audit.id, type(exc).__name__)
        audit.status = "failed"
        audit.error = "job queue unavailable"
        db.commit()
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "job queue unavailable; try again later")
    db.commit()
    db.refresh(audit)
    return _audit_out(audit)


@router.get("/api/audits", response_model=Page[AuditOut])
def list_audits(page: int = 1, page_size: int = 25, repository_id: uuid.UUID | None = None, status_: str | None = Query(None, alias="status"),
                p: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    page_size = max(1, min(page_size, 100))
    stmt = select(Audit).where(Audit.org_id == p.org_id).options(selectinload(Audit.repository))
    if repository_id:
        stmt = stmt.where(Audit.repository_id == repository_id)
    if status_:
        stmt = stmt.where(Audit.status == status_)
    total = db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = db.execute(stmt.order_by(Audit.created_at.desc()).offset((max(page, 1) - 1) * page_size).limit(page_size)).scalars().all()
    return Page(items=[_audit_out(a) for a in rows], total=total, page=page, page_size=page_size)


@router.get("/api/audits/{audit_id}", response_model=AuditDetailOut)
def get_audit_detail(audit_id: uuid.UUID, p: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    a = get_audit(db, audit_id, p)
    out = AuditDetailOut(**_audit_out(a).model_dump())
    out.stages = [StageOut.model_validate(s) for s in a.stages]
    out.scanners = [{"scanner": s.scanner, "status": s.status, "version": s.version, "issue_count": s.issue_count,
                     "duration_ms": s.duration_ms, "error": s.error}
                    for s in db.execute(select(ScannerResult).where(ScannerResult.audit_id == a.id)).scalars()]
    return out


@router.get("/api/audits/{audit_id}/progress")
def audit_progress(audit_id: uuid.UUID, p: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    a = get_audit(db, audit_id, p)
    stages = db.execute(select(AuditStage).where(AuditStage.audit_id == a.id).order_by(AuditStage.position)).scalars().all()
    return {"id": str(a.id), "status": a.status, "progress": a.progress, "cancel_requested": a.cancel_requested,
            "stages": [StageOut.model_validate(s).model_dump(mode="json") for s in stages]}


@router.post("/api/audits/{audit_id}/cancel", response_model=AuditOut)
def cancel_audit(audit_id: uuid.UUID, request: Request, p: Principal = Depends(require_role("member")), db: Session = Depends(get_db)):
    a = get_audit(db, audit_id, p)
    if a.status in TERMINAL:
        raise HTTPException(status.HTTP_409_CONFLICT, f"audit already {a.status}")
    a.cancel_requested = True
    if a.status == "queued":
        a.status = "cancelled"
        for s in a.stages:
            s.status = "cancelled"
        try:
            from app.workers.celery_app import celery

            if a.task_id and a.task_id != "inline":
                celery.control.revoke(a.task_id)
        except Exception:  # noqa: BLE001
            pass
    record_event(db, request, "audit.cancel", p, "audit", str(a.id))
    db.commit()
    return _audit_out(a)


# ------------------------------------------------------------------ findings
def _finding_out(f: Finding, controls: dict[str, ComplianceControl]) -> FindingOut:
    data = {name: getattr(f, name) for name in FindingOut.model_fields if name != "controls"}
    data["controls"] = [{"control_id": fc.control_id, "framework": fc.framework_id, "ref": controls[fc.control_id].ref,
                         "title": controls[fc.control_id].title} for fc in f.controls if fc.control_id in controls]
    return FindingOut.model_validate(data)


def _controls_map(db: Session) -> dict[str, ComplianceControl]:
    return {c.id: c for c in db.execute(select(ComplianceControl)).scalars()}


@router.get("/api/audits/{audit_id}/findings", response_model=Page[FindingOut])
def list_findings(audit_id: uuid.UUID, page: int = 1, page_size: int = 50,
                  severity: list[str] | None = Query(None), framework: str | None = None, control_id: str | None = None,
                  triage_status: str | None = None, origin: str | None = None, q: str | None = Query(None, max_length=200),
                  include_suppressed: bool = False, sort: Literal["severity", "priority", "file"] = "severity",
                  p: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    a = get_audit(db, audit_id, p)
    page_size = max(1, min(page_size, 200))
    stmt = select(Finding).where(Finding.audit_id == a.id, Finding.org_id == p.org_id)
    if not include_suppressed:
        stmt = stmt.where(Finding.suppressed.is_(False))
    if severity:
        stmt = stmt.where(Finding.severity.in_(severity))
    if triage_status:
        stmt = stmt.where(Finding.triage_status == triage_status)
    if origin:
        stmt = stmt.where(Finding.origin == origin)
    if framework or control_id:
        sub = select(FindingControl.finding_id)
        if framework:
            sub = sub.where(FindingControl.framework_id == framework)
        if control_id:
            sub = sub.where(FindingControl.control_id == control_id)
        stmt = stmt.where(Finding.id.in_(sub))
    if q:
        like = f"%{q}%"
        stmt = stmt.where(or_(Finding.title.ilike(like), Finding.file_path.ilike(like), Finding.rule_id.ilike(like),
                              Finding.description.ilike(like), Finding.display_id.ilike(like)))
    total = db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    order = {"severity": [SEV_ORDER, Finding.display_id], "priority": [Finding.priority_score.desc(), Finding.display_id],
             "file": [Finding.file_path, Finding.start_line]}[sort]
    rows = db.execute(stmt.options(selectinload(Finding.controls)).order_by(*order)
                      .offset((max(page, 1) - 1) * page_size).limit(page_size)).scalars().all()
    cmap = _controls_map(db)
    return Page(items=[_finding_out(f, cmap) for f in rows], total=total, page=page, page_size=page_size)


def get_finding(db: Session, finding_id: uuid.UUID, p: Principal) -> Finding:
    f = db.execute(select(Finding).where(Finding.id == finding_id, Finding.org_id == p.org_id).options(selectinload(Finding.controls))).scalar_one_or_none()
    if f is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "finding not found")
    return f


@router.get("/api/findings/{finding_id}")
def finding_detail(finding_id: uuid.UUID, p: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    f = get_finding(db, finding_id, p)
    cmap = _controls_map(db)
    out = _finding_out(f, cmap).model_dump(mode="json")
    out["control_details"] = [{"control_id": c.id, "framework": c.framework_id, "ref": c.ref, "title": c.title, "description": c.description,
                               "category": c.category, "assessability": c.assessability, "limitations": c.limitations}
                              for c in (cmap.get(fc.control_id) for fc in f.controls) if c]
    a = db.get(Audit, f.audit_id)
    out["audit"] = {"id": str(a.id), "repository_id": str(a.repository_id), "repository_name": a.repository.name,
                    "commit_sha": a.commit_sha, "frameworks": a.frameworks}
    return out


@router.patch("/api/findings/{finding_id}/status", response_model=FindingOut)
def update_finding_status(finding_id: uuid.UUID, body: TriageIn, request: Request, p: Principal = Depends(require_role("member")),
                          db: Session = Depends(get_db)):
    f = get_finding(db, finding_id, p)
    if body.triage_status in ("false_positive", "accepted_risk") and not body.note.strip():
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "a justification note is required for this status")
    if f.triage_status != body.triage_status:
        db.add(FindingStatusHistory(finding_id=f.id, user_id=p.user.id, old_status=f.triage_status, new_status=body.triage_status,
                                    note=body.note.strip()))
        record_event(db, request, "finding.triage", p, "finding", str(f.id), {"from": f.triage_status, "to": body.triage_status})
        f.triage_status = body.triage_status
        db.commit()
    return _finding_out(f, _controls_map(db))


@router.get("/api/findings/{finding_id}/history", response_model=list[HistoryOut])
def finding_history(finding_id: uuid.UUID, p: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    f = get_finding(db, finding_id, p)
    rows = db.execute(select(FindingStatusHistory).where(FindingStatusHistory.finding_id == f.id).order_by(FindingStatusHistory.created_at)).scalars()
    return [HistoryOut.model_validate(r) for r in rows]


# ------------------------------------------------------------------ controls & reports
@router.get("/api/audits/{audit_id}/controls")
def audit_controls(audit_id: uuid.UUID, framework: str | None = None, status_: str | None = Query(None, alias="status"),
                   p: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    a = get_audit(db, audit_id, p)
    stmt = (select(ControlAssessmentRow, ComplianceControl).join(ComplianceControl, ComplianceControl.id == ControlAssessmentRow.control_id)
            .where(ControlAssessmentRow.audit_id == a.id))
    if framework:
        stmt = stmt.where(ControlAssessmentRow.framework_id == framework)
    if status_:
        stmt = stmt.where(ControlAssessmentRow.status == status_)
    rows = db.execute(stmt.order_by(ComplianceControl.framework_id, ComplianceControl.sort_order)).all()
    return [{"control_id": c.id, "framework": c.framework_id, "ref": c.ref, "title": c.title, "category": c.category,
             "assessability": c.assessability, "status": r.status, "rationale": r.rationale, "assessed_by": r.assessed_by,
             "confidence": r.confidence, "llm_validation": r.llm_validation, "finding_ids": r.finding_display_ids,
             "evidence": r.evidence, "retrieved_context": r.retrieved_context} for r, c in rows]


def _report(db: Session, a: Audit) -> dict:
    rep = db.execute(select(Report).where(Report.audit_id == a.id)).scalar_one_or_none()
    if rep is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "report not available (audit not completed)")
    content = dict(rep.content)
    # overlay live triage state so exports reflect remediation progress
    triage = {f.display_id: f.triage_status for f in db.execute(select(Finding).where(Finding.audit_id == a.id)).scalars()}
    findings = []
    for f in content.get("findings", []):
        f = dict(f)
        f["triage_status"] = triage.get(f["id"], "open")
        findings.append(f)
    content["findings"] = findings
    content["triage_summary"] = {s: sum(1 for f in findings if f["triage_status"] == s) for s in sorted(set(triage.values()))}
    return content


@router.get("/api/audits/{audit_id}/report")
def get_report(audit_id: uuid.UUID, p: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    return _report(db, get_audit(db, audit_id, p))


@router.get("/api/audits/{audit_id}/report/json")
def report_json(audit_id: uuid.UUID, request: Request, p: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    a = get_audit(db, audit_id, p)
    body = to_json(_report(db, a))
    record_event(db, request, "report.export", p, "audit", str(a.id), {"format": "json"})
    db.commit()
    return Response(body, media_type="application/json",
                    headers={"Content-Disposition": f'attachment; filename="autoaudit-{a.id}.json"'})


@router.get("/api/audits/{audit_id}/report/pdf")
def report_pdf(audit_id: uuid.UUID, request: Request, p: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    a = get_audit(db, audit_id, p)
    body = to_pdf(_report(db, a))
    record_event(db, request, "report.export", p, "audit", str(a.id), {"format": "pdf"})
    db.commit()
    return Response(body, media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="autoaudit-{a.id}.pdf"'})


@router.get("/api/audits/{audit_id}/report/html", response_class=HTMLResponse)
def report_html(audit_id: uuid.UUID, p: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    a = get_audit(db, audit_id, p)
    html = to_html(_report(db, a))
    # a self-contained document: lock it down (no scripts, no external loads)
    return HTMLResponse(html, headers={"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:",
                                       "Content-Disposition": f'inline; filename="autoaudit-{a.id}.html"'})


@router.get("/api/audits/{audit_id}/compare")
def compare(audit_id: uuid.UUID, base: uuid.UUID | None = None, p: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    head = get_audit(db, audit_id, p)
    if base is None:
        prev = db.execute(select(Audit).where(Audit.repository_id == head.repository_id, Audit.org_id == p.org_id,
                                              Audit.created_at < head.created_at, Audit.status.in_(["completed", "completed_with_errors"]))
                          .order_by(Audit.created_at.desc()).limit(1)).scalar_one_or_none()
        if prev is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no earlier completed audit of this repository to compare with")
        base_audit = prev
    else:
        base_audit = get_audit(db, base, p)
        if base_audit.repository_id != head.repository_id:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "audits belong to different repositories")
    return compare_reports(_report(db, base_audit), _report(db, head))


__all__ = ["router", "summarise"]
