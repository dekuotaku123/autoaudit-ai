from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import Principal, get_principal, record_event, require_role
from app.core.db import get_db
from app.models import AuditLog, Membership, User
from app.schemas import MemberIn

router = APIRouter(prefix="/api/org", tags=["organization"])


@router.get("/members")
def members(p: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    rows = db.execute(select(Membership, User).join(User, User.id == Membership.user_id).where(Membership.org_id == p.org_id)).all()
    return [{"user_id": str(u.id), "email": u.email, "full_name": u.full_name, "role": m.role, "since": m.created_at.isoformat()} for m, u in rows]


@router.post("/members", status_code=201)
def add_member(body: MemberIn, request: Request, p: Principal = Depends(require_role("admin")), db: Session = Depends(get_db)):
    user = db.execute(select(User).where(func.lower(User.email) == body.email.lower())).scalar_one_or_none()
    if user is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no registered user with that email")
    if db.execute(select(Membership).where(Membership.user_id == user.id)).first():
        raise HTTPException(status.HTTP_409_CONFLICT, "user already belongs to an organization")
    db.add(Membership(user_id=user.id, org_id=p.org_id, role=body.role))
    record_event(db, request, "org.member_add", p, "user", str(user.id), {"role": body.role})
    db.commit()
    return {"user_id": str(user.id), "role": body.role}


@router.get("/audit-log")
def audit_log(limit: int = 100, p: Principal = Depends(require_role("admin")), db: Session = Depends(get_db)):
    rows = db.execute(select(AuditLog).where(AuditLog.org_id == p.org_id).order_by(AuditLog.created_at.desc()).limit(min(limit, 500))).scalars()
    return [{"id": str(r.id), "action": r.action, "user_id": str(r.user_id) if r.user_id else None, "target_type": r.target_type,
             "target_id": r.target_id, "ip": r.ip, "detail": r.detail, "created_at": r.created_at.isoformat()} for r in rows]
