from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import COOKIE_NAME, Principal, get_principal, rate_limit, record_event
from app.core.config import get_settings
from app.core.db import get_db
from app.core.security import create_access_token, hash_password, needs_rehash, verify_password
from app.models import GitHubConnection, Membership, Organization, User
from app.schemas import LoginIn, MeOut, RegisterIn, TokenOut, UserOut

router = APIRouter(prefix="/api/auth", tags=["auth"])
LOCK_THRESHOLD = 10
LOCK_MINUTES = 15
_DUMMY_HASH = hash_password("timing-equaliser-not-a-real-password")


def _set_cookie(resp: Response, token: str) -> None:
    s = get_settings()
    resp.set_cookie(COOKIE_NAME, token, max_age=s.access_token_ttl_minutes * 60, httponly=True,
                    secure=s.app_env == "production", samesite="strict", path="/")


@router.post("/register", response_model=TokenOut, status_code=201,
             dependencies=[Depends(rate_limit("register", "rate_limit_auth_per_minute"))])
def register(body: RegisterIn, request: Request, response: Response, db: Session = Depends(get_db)):
    if not get_settings().allow_registration:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "registration is disabled")
    email = body.email.lower()
    if db.execute(select(User.id).where(func.lower(User.email) == email)).first():
        raise HTTPException(status.HTTP_409_CONFLICT, "an account with this email already exists")
    user = User(email=email, full_name=body.full_name.strip(), password_hash=hash_password(body.password))
    org = Organization(name=body.organization.strip() or f"{(body.full_name or email.split('@')[0]).strip()}'s workspace")
    db.add_all([user, org])
    db.flush()
    db.add(Membership(user_id=user.id, org_id=org.id, role="owner"))
    record_event(db, request, "auth.register", user_id=user.id, org_id=org.id)
    db.commit()
    token = create_access_token(str(user.id))
    _set_cookie(response, token)
    return TokenOut(access_token=token, expires_in=get_settings().access_token_ttl_minutes * 60)


@router.post("/login", response_model=TokenOut, dependencies=[Depends(rate_limit("login", "rate_limit_auth_per_minute"))])
def login(body: LoginIn, request: Request, response: Response, db: Session = Depends(get_db)):
    email = body.email.lower()
    user = db.execute(select(User).where(func.lower(User.email) == email)).scalar_one_or_none()
    now = datetime.now(timezone.utc)
    generic = HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid email or password")
    if user is None:
        verify_password(body.password, _DUMMY_HASH)  # equalise timing for unknown accounts
        record_event(db, request, "auth.login_failed", detail={"reason": "unknown_account"})
        db.commit()
        raise generic
    if user.locked_until and user.locked_until > now:
        record_event(db, request, "auth.login_locked", user_id=user.id)
        db.commit()
        raise HTTPException(status.HTTP_423_LOCKED, "account temporarily locked after repeated failures; try again later")
    if not user.is_active or not verify_password(body.password, user.password_hash):
        user.failed_logins += 1
        if user.failed_logins >= LOCK_THRESHOLD:
            user.locked_until = now + timedelta(minutes=LOCK_MINUTES)
            user.failed_logins = 0
        record_event(db, request, "auth.login_failed", user_id=user.id)
        db.commit()
        raise generic
    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(body.password)
    user.failed_logins = 0
    user.locked_until = None
    user.last_login_at = now
    record_event(db, request, "auth.login", user_id=user.id)
    db.commit()
    token = create_access_token(str(user.id))
    _set_cookie(response, token)
    return TokenOut(access_token=token, expires_in=get_settings().access_token_ttl_minutes * 60)


@router.post("/logout", status_code=204)
def logout(response: Response):
    response.delete_cookie(COOKIE_NAME, path="/")
    response.status_code = 204
    return response


@router.get("/me", response_model=MeOut)
def me(p: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    org = db.get(Organization, p.org_id)
    gh = db.execute(select(GitHubConnection.id).where(GitHubConnection.user_id == p.user.id)).first() is not None
    s = get_settings()
    return MeOut(user=UserOut.model_validate(p.user), organization={"id": str(org.id), "name": org.name}, role=p.role,
                 github_connected=gh, github_oauth_available=bool(s.github_client_id and s.github_client_secret))
