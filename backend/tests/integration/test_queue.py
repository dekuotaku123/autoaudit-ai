"""Job-queue integration: Redis-backed Celery task idempotency and locking."""
from __future__ import annotations

import uuid

import redis

from app.core.config import get_settings
from app.workers import tasks


def test_duplicate_delivery_is_skipped_while_locked(monkeypatch):
    calls = []
    monkeypatch.setattr(tasks, "execute_audit", lambda aid: calls.append(aid) or "completed")
    aid = str(uuid.uuid4())
    r = redis.Redis.from_url(get_settings().redis_url)
    lock = r.lock(f"audit-lock:{aid}", timeout=30)
    assert lock.acquire()
    try:
        assert tasks.run_audit.apply(args=[aid]).get() == "duplicate"
        assert calls == []
    finally:
        lock.release()
    assert tasks.run_audit.apply(args=[aid]).get() == "completed"
    assert calls == [aid]


def test_finished_audit_is_not_rerun(client):
    from app.core.db import session_scope
    from app.models import Audit, Organization, Repository
    from app.services.audit_runner import execute_audit

    with session_scope() as db:
        org = Organization(name="q")
        db.add(org)
        db.flush()
        repo = Repository(org_id=org.id, name="r", source_type="zip")
        db.add(repo)
        db.flush()
        a = Audit(org_id=org.id, repository_id=repo.id, frameworks=["soc2"], status="completed")
        db.add(a)
        db.flush()
        aid = a.id
    assert execute_audit(aid) == "completed"


def test_celery_routes_to_audit_queue():
    from app.workers.celery_app import celery

    assert celery.conf.task_acks_late and celery.conf.worker_prefetch_multiplier == 1
    assert celery.conf.task_default_queue == "audits"
