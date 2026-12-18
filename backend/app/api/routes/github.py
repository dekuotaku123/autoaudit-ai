"""Optional GitHub OAuth integration (private repository access).

Scopes requested: `repo` (needed to clone private repositories; GitHub OAuth Apps have no
read-only private-repo scope) and `read:user`. The token is Fernet-encrypted at rest, is never
returned by the API, and is passed to git via environment configuration only.
"""
from __future__ import annotations

import secrets
from urllib.parse import urlencode

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import Principal, get_principal, limiter, record_event
from app.core.config import get_settings
from app.core.db import get_db
from app.core.security import decrypt_str, encrypt_str, keyed_hash
from app.models import GitHubConnection

router = APIRouter(prefix="/api/github", tags=["github"])
SCOPES = "repo read:user"


def _require_configured():
    s = get_settings()
    if not (s.github_client_id and s.github_client_secret):
        raise HTTPException(status.HTTP_501_NOT_IMPLEMENTED, "GitHub OAuth is not configured on this server")
    return s


@router.get("/status")
def gh_status(p: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    s = get_settings()
    conn = db.execute(select(GitHubConnection).where(GitHubConnection.user_id == p.user.id)).scalar_one_or_none()
    return {"configured": bool(s.github_client_id and s.github_client_secret), "connected": conn is not None,
            "login": conn.github_login if conn else None, "scopes": conn.scopes if conn else None}


@router.get("/login")
def gh_login(p: Principal = Depends(get_principal)):
    s = _require_configured()
    nonce = secrets.token_urlsafe(24)
    state = f"{p.user.id}.{nonce}.{keyed_hash(f'{p.user.id}.{nonce}', 'gh-oauth-state', 32)}"
    params = {"client_id": s.github_client_id, "redirect_uri": s.github_oauth_redirect_url, "scope": SCOPES, "state": state,
              "allow_signup": "false"}
    return {"authorize_url": f"https://github.com/login/oauth/authorize?{urlencode(params)}"}


@router.get("/callback")
def gh_callback(code: str, state: str, request: Request, db: Session = Depends(get_db)):
    s = _require_configured()
    try:
        user_id, nonce, sig = state.split(".")
    except ValueError:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid state")
    if not secrets.compare_digest(sig, keyed_hash(f"{user_id}.{nonce}", "gh-oauth-state", 32)):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid state")
    ok, _ = limiter.hit(f"gh-state:{nonce}", 1, 900)  # single use
    if not ok:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "state already used")
    with httpx.Client(timeout=15, follow_redirects=False) as client:
        r = client.post("https://github.com/login/oauth/access_token", headers={"Accept": "application/json"},
                        data={"client_id": s.github_client_id, "client_secret": s.github_client_secret.get_secret_value(),
                              "code": code, "redirect_uri": s.github_oauth_redirect_url})
        token = r.json().get("access_token") if r.status_code == 200 else None
        if not token:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "GitHub did not return an access token")
        u = client.get("https://api.github.com/user", headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"})
        login = u.json().get("login", "unknown") if u.status_code == 200 else "unknown"
        scopes = u.headers.get("x-oauth-scopes", "")
    import uuid as _uuid

    uid = _uuid.UUID(user_id)
    conn = db.execute(select(GitHubConnection).where(GitHubConnection.user_id == uid)).scalar_one_or_none()
    if conn is None:
        conn = GitHubConnection(user_id=uid, github_login=login, token_encrypted=encrypt_str(token), scopes=scopes)
        db.add(conn)
    else:
        conn.github_login, conn.token_encrypted, conn.scopes = login, encrypt_str(token), scopes
    record_event(db, request, "github.connect", user_id=uid, detail={"login": login})
    db.commit()
    return RedirectResponse(f"{s.frontend_url}/repositories?github=connected", status_code=302)


@router.get("/repos")
def gh_repos(page: int = 1, p: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    conn = db.execute(select(GitHubConnection).where(GitHubConnection.user_id == p.user.id)).scalar_one_or_none()
    if conn is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "GitHub is not connected")
    with httpx.Client(timeout=15) as client:
        r = client.get("https://api.github.com/user/repos", params={"per_page": 50, "page": max(1, page), "sort": "updated"},
                       headers={"Authorization": f"Bearer {decrypt_str(conn.token_encrypted)}", "Accept": "application/vnd.github+json"})
    if r.status_code != 200:
        raise HTTPException(status.HTTP_502_BAD_GATEWAY, "GitHub API request failed")
    return [{"full_name": x["full_name"], "private": x["private"], "default_branch": x["default_branch"], "html_url": x["html_url"],
             "clone_url": x["clone_url"], "updated_at": x["updated_at"]} for x in r.json()]


@router.delete("/connection", status_code=204)
def gh_disconnect(request: Request, p: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    conn = db.execute(select(GitHubConnection).where(GitHubConnection.user_id == p.user.id)).scalar_one_or_none()
    if conn:
        db.delete(conn)
        record_event(db, request, "github.disconnect", p)
        db.commit()
