from __future__ import annotations

import uuid
from pathlib import Path

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import Principal, get_principal, rate_limit, record_event, require_role
from app.core.db import get_db
from app.core.security import decrypt_str
from app.ingestion.git_fetch import GitFetchError, list_remote_branches, validate_branch, validate_repo_url
from app.models import Audit, GitHubConnection, Repository, RepositoryFile, RepositorySnapshot
from app.schemas import ConnectRepoIn, Page, RepositoryOut, SnapshotOut
from app.services.repositories import store_upload

router = APIRouter(prefix="/api/repositories", tags=["repositories"])


def get_repo(db: Session, repo_id: uuid.UUID, p: Principal) -> Repository:
    repo = db.execute(select(Repository).where(Repository.id == repo_id, Repository.org_id == p.org_id)).scalar_one_or_none()
    if repo is None:  # 404 (not 403) so other tenants' ids are not disclosed
        raise HTTPException(status.HTTP_404_NOT_FOUND, "repository not found")
    return repo


def _out(db: Session, repo: Repository) -> RepositoryOut:
    out = RepositoryOut.model_validate(repo)
    snap = db.execute(select(RepositorySnapshot).where(RepositorySnapshot.repository_id == repo.id, RepositorySnapshot.status == "ready")
                      .order_by(RepositorySnapshot.created_at.desc()).limit(1)).scalar_one_or_none()
    if snap is None:
        snap = db.execute(select(RepositorySnapshot).where(RepositorySnapshot.repository_id == repo.id)
                          .order_by(RepositorySnapshot.created_at.desc()).limit(1)).scalar_one_or_none()
    out.latest_snapshot = SnapshotOut.model_validate(snap) if snap else None
    out.audit_count = db.execute(select(func.count()).select_from(Audit).where(Audit.repository_id == repo.id)).scalar_one()
    last = db.execute(select(Audit).where(Audit.repository_id == repo.id).order_by(Audit.created_at.desc()).limit(1)).scalar_one_or_none()
    if last:
        out.last_audit = {"id": str(last.id), "status": last.status, "created_at": last.created_at.isoformat(),
                          "summary": last.summary, "frameworks": last.frameworks}
    return out


@router.get("", response_model=Page[RepositoryOut])
def list_repositories(page: int = 1, page_size: int = 25, q: str | None = None, p: Principal = Depends(get_principal),
                      db: Session = Depends(get_db)):
    page_size = max(1, min(page_size, 100))
    stmt = select(Repository).where(Repository.org_id == p.org_id)
    if q:
        stmt = stmt.where(Repository.name.ilike(f"%{q[:100]}%"))
    total = db.execute(select(func.count()).select_from(stmt.subquery())).scalar_one()
    rows = db.execute(stmt.order_by(Repository.updated_at.desc()).offset((max(page, 1) - 1) * page_size).limit(page_size)).scalars().all()
    return Page(items=[_out(db, r) for r in rows], total=total, page=page, page_size=page_size)


@router.post("/upload", response_model=RepositoryOut, status_code=201,
             dependencies=[Depends(rate_limit("upload", "rate_limit_upload_per_hour", period=3600, per="user"))])
async def upload_repository(request: Request, file: UploadFile = File(...), name: str = Form(..., max_length=200),
                            description: str = Form("", max_length=500), p: Principal = Depends(require_role("member")),
                            db: Session = Depends(get_db)):
    name = name.strip()
    if not name:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "name is required")
    path, sha, size = await store_upload(file)
    repo = Repository(org_id=p.org_id, name=name, source_type="zip", description=description, created_by=p.user.id)
    db.add(repo)
    db.flush()
    db.add(RepositorySnapshot(repository_id=repo.id, upload_path=str(path), upload_sha256=sha, total_bytes=size, status="pending"))
    record_event(db, request, "repository.upload", p, "repository", str(repo.id), {"bytes": size, "sha256": sha})
    db.commit()
    return _out(db, repo)


@router.post("/{repo_id}/snapshots", response_model=SnapshotOut, status_code=201,
             dependencies=[Depends(rate_limit("upload", "rate_limit_upload_per_hour", period=3600, per="user"))])
async def upload_snapshot(repo_id: uuid.UUID, request: Request, file: UploadFile = File(...),
                          p: Principal = Depends(require_role("member")), db: Session = Depends(get_db)):
    """Upload a new version of a ZIP-sourced repository (enables historical comparison)."""
    repo = get_repo(db, repo_id, p)
    if repo.source_type != "zip":
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "new versions of Git repositories are fetched automatically per audit")
    path, sha, size = await store_upload(file)
    snap = RepositorySnapshot(repository_id=repo.id, upload_path=str(path), upload_sha256=sha, total_bytes=size, status="pending")
    db.add(snap)
    record_event(db, request, "repository.snapshot_upload", p, "repository", str(repo.id), {"bytes": size})
    db.commit()
    return SnapshotOut.model_validate(snap)


@router.post("/connect", response_model=RepositoryOut, status_code=201,
             dependencies=[Depends(rate_limit("connect", "rate_limit_auth_per_minute", per="user"))])
def connect_repository(body: ConnectRepoIn, request: Request, p: Principal = Depends(require_role("member")),
                       db: Session = Depends(get_db)):
    token = None
    if body.source == "github":
        conn = db.execute(select(GitHubConnection).where(GitHubConnection.user_id == p.user.id)).scalar_one_or_none()
        if conn is None:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "connect your GitHub account first")
        token = decrypt_str(conn.token_encrypted)
    try:
        parsed = validate_repo_url(body.url)
        if token and parsed.host != "github.com":
            # the user's GitHub OAuth token must never be sent to another host
            raise GitFetchError("GitHub-connected repositories must be hosted on github.com")
        branch = validate_branch(body.branch)
        branches = list_remote_branches(parsed.url, token)
    except GitFetchError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc))
    if branch and branch not in branches:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, f"branch {branch!r} not found")
    default = branch or ("main" if "main" in branches else "master" if "master" in branches else (branches[0] if branches else None))
    repo = Repository(org_id=p.org_id, name=(body.name or f"{parsed.owner}/{parsed.name}").strip()[:200], source_type=body.source,
                      source_url=parsed.url, default_branch=default, description=body.description, created_by=p.user.id)
    db.add(repo)
    record_event(db, request, "repository.connect", p, "repository", None, {"url": parsed.url, "source": body.source})
    db.commit()
    return _out(db, repo)


@router.get("/{repo_id}", response_model=RepositoryOut)
def get_repository(repo_id: uuid.UUID, p: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    return _out(db, get_repo(db, repo_id, p))


@router.get("/{repo_id}/snapshots", response_model=list[SnapshotOut])
def list_snapshots(repo_id: uuid.UUID, p: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    repo = get_repo(db, repo_id, p)
    rows = db.execute(select(RepositorySnapshot).where(RepositorySnapshot.repository_id == repo.id)
                      .order_by(RepositorySnapshot.created_at.desc()).limit(100)).scalars().all()
    return [SnapshotOut.model_validate(s) for s in rows]


@router.get("/{repo_id}/branches")
def branches(repo_id: uuid.UUID, p: Principal = Depends(get_principal), db: Session = Depends(get_db)):
    repo = get_repo(db, repo_id, p)
    if repo.source_type == "zip":
        return {"branches": []}
    token = None
    if repo.source_type == "github":
        conn = db.execute(select(GitHubConnection).where(GitHubConnection.user_id == p.user.id)).scalar_one_or_none()
        token = decrypt_str(conn.token_encrypted) if conn else None
    try:
        return {"branches": list_remote_branches(repo.source_url, token), "default": repo.default_branch}
    except GitFetchError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc))


@router.get("/{repo_id}/files")
def snapshot_files(repo_id: uuid.UUID, snapshot_id: uuid.UUID | None = None, p: Principal = Depends(get_principal),
                   db: Session = Depends(get_db)):
    """File inventory (metadata only) of a snapshot."""
    repo = get_repo(db, repo_id, p)
    q = select(RepositorySnapshot).where(RepositorySnapshot.repository_id == repo.id, RepositorySnapshot.status == "ready")
    if snapshot_id:
        q = q.where(RepositorySnapshot.id == snapshot_id)
    snap = db.execute(q.order_by(RepositorySnapshot.created_at.desc()).limit(1)).scalar_one_or_none()
    if snap is None:
        return {"snapshot": None, "files": []}
    files = db.execute(select(RepositoryFile).where(RepositoryFile.snapshot_id == snap.id).order_by(RepositoryFile.path).limit(5000)).scalars().all()
    return {"snapshot": SnapshotOut.model_validate(snap).model_dump(mode="json"),
            "files": [{"path": f.path, "language": f.language, "size_bytes": f.size_bytes, "line_count": f.line_count,
                       "excluded_reason": f.excluded_reason, "sensitive": f.sensitive, "indexed": f.indexed} for f in files]}


@router.delete("/{repo_id}", status_code=204)
def delete_repository(repo_id: uuid.UUID, request: Request, p: Principal = Depends(require_role("admin")),
                      db: Session = Depends(get_db)):
    repo = get_repo(db, repo_id, p)
    uploads = [s.upload_path for s in repo.snapshots if s.upload_path]
    record_event(db, request, "repository.delete", p, "repository", str(repo.id), {"name": repo.name})
    db.delete(repo)
    db.commit()
    for path in uploads:
        Path(path).unlink(missing_ok=True)
