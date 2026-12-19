"""Authentication, tenant context, RBAC and rate limiting dependencies."""
from __future__ import annotations

import time
import uuid
from collections import defaultdict
from dataclasses import dataclass
from threading import Lock

import jwt
from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.db import get_db
from app.core.security import decode_access_token
from app.models import AuditLog, Membership, User

ROLE_RANK = {"viewer": 0, "member": 1, "admin": 2, "owner": 3}
COOKIE_NAME = "aa_session"
CSRF_HEADER = "x-autoaudit-csrf"


@dataclass
class Principal:
    user: User
    org_id: uuid.UUID
    role: str

    def require(self, role: str) -> None:
        if ROLE_RANK[self.role] < ROLE_RANK[role]:
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"requires role '{role}' or higher")


def _token_from_request(request: Request) -> tuple[str | None, bool]:
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip(), False
    cookie = request.cookies.get(COOKIE_NAME)
    return (cookie, True) if cookie else (None, False)


def get_principal(request: Request, db: Session = Depends(get_db)) -> Principal:
    token, from_cookie = _token_from_request(request)
    if not token:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "not authenticated", headers={"WWW-Authenticate": "Bearer"})
    # Cookie-authenticated state-changing requests must carry a custom header (CSRF defence; cross-site forms cannot set it).
    if from_cookie and request.method not in ("GET", "HEAD", "OPTIONS") and request.headers.get(CSRF_HEADER) != "1":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "missing CSRF header")
    try:
        payload = decode_access_token(token)
        user_id = uuid.UUID(payload["sub"])
    except (jwt.PyJWTError, ValueError, KeyError):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid or expired token", headers={"WWW-Authenticate": "Bearer"})
    user = db.get(User, user_id)
    if user is None or not user.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "account disabled or missing")
    m = db.execute(select(Membership).where(Membership.user_id == user.id).order_by(Membership.created_at)).scalars().first()
    if m is None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "user has no organization")
    request.state.user_id = str(user.id)
    request.state.org_id = str(m.org_id)
    return Principal(user, m.org_id, m.role)


def require_role(role: str):
    def dep(p: Principal = Depends(get_principal)) -> Principal:
        p.require(role)
        return p

    return dep


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def record_event(db: Session, request: Request | None, action: str, principal: Principal | None = None,
                 target_type: str | None = None, target_id: str | None = None, detail: dict | None = None,
                 user_id: uuid.UUID | None = None, org_id: uuid.UUID | None = None) -> None:
    db.add(AuditLog(org_id=principal.org_id if principal else org_id, user_id=principal.user.id if principal else user_id,
                    action=action, target_type=target_type, target_id=target_id,
                    ip=client_ip(request) if request else None, detail=detail))


# ---------------------------------------------------------------- rate limiting
class RateLimiter:
    """Fixed-window limiter backed by Redis, with an in-process fallback if Redis is unavailable."""

    def __init__(self) -> None:
        self._redis = None
        self._redis_checked = 0.0
        self._local: dict[str, list[float]] = defaultdict(list)
        self._lock = Lock()

    def _client(self):
        now = time.monotonic()
        if self._redis is None and now - self._redis_checked > 30:
            self._redis_checked = now
            try:
                import redis

                r = redis.Redis.from_url(get_settings().redis_url, socket_timeout=1, socket_connect_timeout=1)
                r.ping()
                self._redis = r
            except Exception:  # noqa: BLE001
                self._redis = None
        return self._redis

    def hit(self, key: str, limit: int, period: int) -> tuple[bool, int]:
        window = int(time.time() // period)
        r = self._client()
        if r is not None:
            try:
                k = f"rl:{key}:{window}"
                pipe = r.pipeline()
                pipe.incr(k)
                pipe.expire(k, period + 1)
                count = int(pipe.execute()[0])
                return count <= limit, max(0, limit - count)
            except Exception:  # noqa: BLE001
                self._redis = None
        with self._lock:
            now = time.time()
            bucket = [t for t in self._local[key] if t > now - period]
            bucket.append(now)
            self._local[key] = bucket
            return len(bucket) <= limit, max(0, limit - len(bucket))


limiter = RateLimiter()


def rate_limit(bucket: str, limit_attr: str, period: int = 60, per: str = "ip"):
    def check(ident: str) -> None:
        limit = getattr(get_settings(), limit_attr)
        ok, _ = limiter.hit(f"{bucket}:{ident}", limit, period)
        if not ok:
            raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "rate limit exceeded; try again later",
                                headers={"Retry-After": str(period)})

    if per == "user":
        # Depends on the principal so authentication has resolved the user before the limit is applied
        # (route-level dependencies run before endpoint parameters; FastAPI caches get_principal per request).
        def user_dep(p: Principal = Depends(get_principal)) -> None:
            check(f"user:{p.user.id}")

        return user_dep

    def ip_dep(request: Request) -> None:
        check(client_ip(request))

    return ip_dep
