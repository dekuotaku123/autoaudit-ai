"""Celery tasks."""
from __future__ import annotations

import logging

import redis

from app.core.config import get_settings
from app.services.audit_runner import execute_audit
from app.workers.celery_app import celery

log = logging.getLogger(__name__)


@celery.task(name="app.workers.tasks.run_audit", bind=True, max_retries=2, default_retry_delay=30, acks_late=True)
def run_audit(self, audit_id: str) -> str:
    """Run one audit. A Redis lock guarantees a single concurrent execution per audit (idempotency under redelivery)."""
    r = redis.Redis.from_url(get_settings().redis_url)
    lock = r.lock(f"audit-lock:{audit_id}", timeout=4 * 3600, blocking_timeout=5)
    if not lock.acquire():
        log.warning("audit %s is already being processed; skipping duplicate delivery", audit_id)
        return "duplicate"
    try:
        return execute_audit(audit_id)
    except redis.exceptions.ConnectionError as exc:  # transient infrastructure failure
        raise self.retry(exc=exc)
    finally:
        try:
            lock.release()
        except redis.exceptions.LockError:
            pass
