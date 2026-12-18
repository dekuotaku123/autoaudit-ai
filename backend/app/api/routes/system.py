from __future__ import annotations

import shutil
import time

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app import __version__
from app.api.deps import Principal, get_principal
from app.core.config import get_settings
from app.core.db import get_db
from app.models import Audit, ComplianceControl, ControlAssessmentRow, Finding, Framework, Repository
from app.scanners.catalog import ALL_RULES

router = APIRouter(tags=["system"])


@router.get("/api/health")
def health(db: Session = Depends(get_db)):
    try:
        db.execute(text("SELECT 1"))
    except Exception:  # noqa: BLE001
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "database unavailable")
    return {"status": "ok", "version": __version__}


@router.get("/api/system/status")
def system_status(p: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    s = get_settings()
    out: dict = {"version": __version__, "environment": s.app_env}
    t = time.monotonic()
    try:
        db.execute(text("SELECT 1"))
        ext = db.execute(text("SELECT extversion FROM pg_extension WHERE extname='vector'")).scalar()
        out["database"] = {"status": "ok", "latency_ms": int((time.monotonic() - t) * 1000), "pgvector": ext}
    except Exception as exc:  # noqa: BLE001
        out["database"] = {"status": "error", "error": type(exc).__name__}
    try:
        import redis

        r = redis.Redis.from_url(s.redis_url, socket_timeout=2)
        r.ping()
        out["redis"] = {"status": "ok"}
        try:
            out["queue"] = {"pending_jobs": int(r.llen("audits"))}
        except Exception:  # noqa: BLE001
            pass
    except Exception as exc:  # noqa: BLE001
        out["redis"] = {"status": "error", "error": type(exc).__name__}
    try:
        from app.workers.celery_app import celery

        replies = celery.control.ping(timeout=1.5) or []
        out["workers"] = {"status": "ok" if replies else "none", "count": len(replies)}
    except Exception as exc:  # noqa: BLE001
        out["workers"] = {"status": "error", "error": type(exc).__name__}
    out["scanners"] = {name: bool(shutil.which(name)) for name in ("semgrep", "bandit", "gitleaks", "git")}
    out["llm"] = {"provider": s.llm_provider, "configured": s.llm_enabled, "model": s.gemini_model if s.llm_enabled else None,
                  "embedding_model": s.gemini_embedding_model if s.llm_enabled else f"local-hash-v1:{s.embedding_dim}",
                  "mode": "gemini" if s.llm_enabled else "deterministic (no GEMINI_API_KEY)"}
    out["osv"] = {"enabled": s.osv_enabled}
    out["github_oauth"] = {"configured": bool(s.github_client_id and s.github_client_secret)}
    out["demo_mode"] = s.demo_mode
    return out


@router.get("/api/dashboard")
def dashboard(p: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    org = p.org_id
    repos = db.execute(select(func.count()).select_from(Repository).where(Repository.org_id == org)).scalar_one()
    audits = db.execute(select(func.count()).select_from(Audit).where(Audit.org_id == org)).scalar_one()
    active = db.execute(select(func.count()).select_from(Audit).where(Audit.org_id == org, Audit.status.in_(["queued", "running"]))).scalar_one()
    # findings from the latest completed audit of each repository (current posture)
    latest = (select(Audit.repository_id, func.max(Audit.created_at).label("mx"))
              .where(Audit.org_id == org, Audit.status.in_(["completed", "completed_with_errors"])).group_by(Audit.repository_id).subquery())
    latest_ids = select(Audit.id).join(latest, (Audit.repository_id == latest.c.repository_id) & (Audit.created_at == latest.c.mx))
    sev_rows = db.execute(select(Finding.severity, func.count()).where(Finding.audit_id.in_(latest_ids), Finding.suppressed.is_(False),
                                                                       Finding.triage_status.notin_(["resolved", "false_positive"]))
                          .group_by(Finding.severity)).all()
    by_sev = {s: 0 for s in ("critical", "high", "medium", "low", "info")}
    by_sev.update({s: n for s, n in sev_rows})
    fw_rows = db.execute(select(ControlAssessmentRow.framework_id, ControlAssessmentRow.status, func.count())
                         .where(ControlAssessmentRow.audit_id.in_(latest_ids)).group_by(ControlAssessmentRow.framework_id, ControlAssessmentRow.status)).all()
    frameworks: dict[str, dict] = {}
    for fw, st, n in fw_rows:
        frameworks.setdefault(fw, {})[st] = n
    names = {f.id: f.name for f in db.execute(select(Framework)).scalars()}
    totals = dict(db.execute(select(ComplianceControl.framework_id, func.count()).group_by(ComplianceControl.framework_id)).all())
    fw_cov = []
    for fid, counts in frameworks.items():
        assessed = sum(counts.values())
        with_ev = counts.get("potentially_non_compliant", 0) + counts.get("evidence_of_implementation", 0)
        fw_cov.append({"framework": fid, "name": names.get(fid, fid), "statuses": counts, "control_assessments": assessed,
                       "controls_in_framework": totals.get(fid, 0),
                       "evidence_coverage_pct": round(100 * with_ev / assessed, 1) if assessed else 0.0})
    recent = db.execute(select(Audit).where(Audit.org_id == org).order_by(Audit.created_at.desc()).limit(8)).scalars().all()
    trend = db.execute(select(Audit).where(Audit.org_id == org, Audit.status.in_(["completed", "completed_with_errors"]))
                       .order_by(Audit.created_at.desc()).limit(12)).scalars().all()
    return {
        "repositories": repos, "audits": audits, "active_audits": active, "findings_by_severity": by_sev,
        "critical_findings": by_sev["critical"], "high_findings": by_sev["high"], "framework_coverage": fw_cov,
        "coverage_definition": "Per framework: share of control assessments (latest audit per repository) with a mapped finding or "
                               "positive repository evidence. Not a compliance percentage.",
        "recent_audits": [{"id": str(a.id), "repository_id": str(a.repository_id), "repository_name": a.repository.name, "status": a.status,
                           "progress": a.progress, "frameworks": a.frameworks, "created_at": a.created_at.isoformat(),
                           "summary": a.summary} for a in recent],
        "trend": [{"id": str(a.id), "repository_name": a.repository.name, "created_at": a.created_at.isoformat(),
                   "by_severity": (a.summary or {}).get("by_severity", {})} for a in reversed(trend)],
    }


@router.get("/api/frameworks")
def frameworks(p: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    counts = db.execute(select(ComplianceControl.framework_id, ComplianceControl.assessability, func.count())
                        .group_by(ComplianceControl.framework_id, ComplianceControl.assessability)).all()
    by: dict[str, dict] = {}
    for fid, a, n in counts:
        by.setdefault(fid, {})[a] = n
    return [{"id": f.id, "name": f.name, "full_name": f.full_name, "version": f.version, "source_url": f.source_url,
             "attribution": f.attribution, "disclaimer": f.disclaimer, "assessability": by.get(f.id, {}),
             "control_count": sum(by.get(f.id, {}).values())} for f in db.execute(select(Framework).order_by(Framework.id)).scalars()]


@router.get("/api/frameworks/{framework_id}/controls")
def framework_controls(framework_id: str, p: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    if db.get(Framework, framework_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "framework not found")
    rows = db.execute(select(ComplianceControl).where(ComplianceControl.framework_id == framework_id).order_by(ComplianceControl.sort_order)).scalars()
    return [{"id": c.id, "ref": c.ref, "title": c.title, "description": c.description, "category": c.category, "objective": c.objective,
             "assessability": c.assessability, "evidence_tags": c.evidence_tags, "detection_strategy": c.detection_strategy,
             "file_types": c.file_types, "remediation": c.remediation, "limitations": c.limitations} for c in rows]


@router.get("/api/rules")
def rules(p: Principal = Depends(get_principal)):
    return [{"id": r.id, "title": r.title, "description": r.description, "severity": r.severity, "confidence": r.confidence,
             "tags": list(r.tags), "cwe": r.cwe, "remediation": r.remediation, "false_positive_notes": r.false_positive_notes}
            for r in sorted(ALL_RULES.values(), key=lambda r: r.id)]
