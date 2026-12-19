"""Seed a demo workspace: a demo user, the bundled sample repository (labelled Demo) and one real audit.

    python -m app.scripts.seed_demo                      # inside the api container
    DEMO_EMAIL=demo@example.com DEMO_PASSWORD='…' python -m app.scripts.seed_demo

Idempotent: re-running reuses the existing demo user, organization and repository, and only runs a new audit
when the demo repository has no completed audit yet. The audit is a real pipeline run (deterministic unless an
LLM key is configured); nothing is fabricated. The sample repository contains DUMMY credentials only.
"""
from __future__ import annotations

import hashlib
import os
import secrets
import shutil
import sys
import tempfile
import uuid
import zipfile
from pathlib import Path

from sqlalchemy import select

from app.core.config import get_settings
from app.core.db import session_scope
from app.core.security import hash_password
from app.models import Audit, Membership, Organization, Repository, RepositorySnapshot, User
from app.services.audit_runner import create_stage_rows, execute_audit
from app.services.repositories import precheck_zip

DEMO_ORG = "Demo Workspace"
DEMO_REPO = "vulnerable-clinic-app (demo)"
FRAMEWORKS = ["hipaa", "iso27001", "soc2"]


def _sample_dir() -> Path:
    env = os.environ.get("SAMPLE_REPO")
    candidates = [Path(env)] if env else []
    here = Path(__file__).resolve()
    candidates += [Path("/app/demo/vulnerable-clinic-app")] + [p / "sample_repositories" / "vulnerable-clinic-app" for p in here.parents]
    for c in candidates:
        if c.is_dir():
            return c
    sys.exit("sample repository not found; set SAMPLE_REPO to the vulnerable-clinic-app directory")


def _zip_sample(src: Path) -> tuple[Path, str, int]:
    """Zip the sample into the upload directory exactly like a user upload would be stored."""
    upload_dir = Path(get_settings().upload_dir)
    upload_dir.mkdir(parents=True, exist_ok=True)
    dest = upload_dir / f"{uuid.uuid4()}.zip"
    with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as tmp:
        tmp_path = Path(tmp.name)
    with zipfile.ZipFile(tmp_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for p in sorted(src.rglob("*")):
            if p.is_file() and "__pycache__" not in p.parts:
                zf.write(p, Path(src.name) / p.relative_to(src))
    shutil.move(tmp_path, dest)
    os.chmod(dest, 0o600)
    precheck_zip(dest)
    data = dest.read_bytes()
    return dest, hashlib.sha256(data).hexdigest(), len(data)


def seed() -> dict:
    email = os.environ.get("DEMO_EMAIL", "demo@example.com").strip().lower()
    password = os.environ.get("DEMO_PASSWORD") or ""
    generated = False
    with session_scope() as db:
        user = db.execute(select(User).where(User.email == email)).scalar_one_or_none()
        if user is None:
            if not password:
                password, generated = "Demo-" + secrets.token_urlsafe(12), True
            user = User(email=email, full_name="Demo User", password_hash=hash_password(password))
            org = Organization(name=DEMO_ORG)
            db.add_all([user, org])
            db.flush()
            db.add(Membership(user_id=user.id, org_id=org.id, role="owner"))
            db.flush()
        org_id = db.execute(select(Membership.org_id).where(Membership.user_id == user.id)).scalars().first()

        repo = db.execute(select(Repository).where(Repository.org_id == org_id, Repository.is_demo.is_(True))).scalars().first()
        if repo is None:
            path, sha, size = _zip_sample(_sample_dir())
            repo = Repository(org_id=org_id, name=DEMO_REPO, source_type="zip", is_demo=True, created_by=user.id,
                              description="Intentionally vulnerable sample app with DUMMY credentials, bundled for the demo.")
            db.add(repo)
            db.flush()
            db.add(RepositorySnapshot(repository_id=repo.id, upload_path=str(path), upload_sha256=sha, total_bytes=size, status="pending"))
            db.flush()

        done = db.execute(select(Audit).where(Audit.repository_id == repo.id, Audit.status.in_(["completed", "completed_with_errors"]))).scalars().first()
        audit_id = None
        if done is None:
            snap = db.execute(select(RepositorySnapshot).where(RepositorySnapshot.repository_id == repo.id)
                              .order_by(RepositorySnapshot.created_at.desc())).scalars().first()
            audit = Audit(org_id=org_id, repository_id=repo.id, snapshot_id=snap.id, requested_by=user.id, frameworks=FRAMEWORKS,
                          status="queued", analysis_mode="auto")
            db.add(audit)
            db.flush()
            create_stage_rows(db, audit)
            audit_id = audit.id
        repo_id = repo.id

    status = execute_audit(audit_id) if audit_id else "already seeded"  # runs in-process; no Celery worker needed
    out = {"email": email, "repository_id": str(repo_id), "audit": str(audit_id) if audit_id else None, "status": status}
    if generated:
        out["password"] = password  # printed once, only when this run created the user
    return out


if __name__ == "__main__":
    print(seed())
