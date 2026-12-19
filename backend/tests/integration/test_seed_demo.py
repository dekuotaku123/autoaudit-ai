"""Demo seed: creates a demo user, a demo-labelled sample repository and one real completed audit; idempotent."""
from __future__ import annotations

import uuid

from sqlalchemy import func, select


def test_seed_demo_is_real_and_idempotent(client, monkeypatch, sample_repo, tmp_path):
    from app.core.config import reset_settings_cache
    from app.core.db import session_scope
    from app.models import Audit, Finding, Repository
    from app.scripts.seed_demo import seed

    monkeypatch.setenv("DEMO_EMAIL", "seed-demo@example.com")
    monkeypatch.setenv("DEMO_PASSWORD", "Seed!Demo-Passw0rd")
    monkeypatch.setenv("SAMPLE_REPO", str(sample_repo))
    monkeypatch.setenv("UPLOAD_DIR", str(tmp_path / "uploads"))
    reset_settings_cache()

    first = seed()
    assert first["status"] in ("completed", "completed_with_errors")
    assert "password" not in first  # a supplied password is never echoed

    second = seed()
    assert second["status"] == "already seeded" and second["repository_id"] == first["repository_id"]

    with session_scope() as db:
        repo = db.get(Repository, uuid.UUID(first["repository_id"]))
        assert repo.is_demo
        audits = db.execute(select(Audit).where(Audit.repository_id == repo.id)).scalars().all()
        assert len(audits) == 1
        n = db.execute(select(func.count()).select_from(Finding).where(Finding.audit_id == audits[0].id)).scalar_one()
        assert n > 0

    r = client.post("/api/auth/login", json={"email": "seed-demo@example.com", "password": "Seed!Demo-Passw0rd"})
    assert r.status_code == 200, r.text
    client.cookies.clear()
