"""Celery application (Redis broker/result backend)."""
from __future__ import annotations

from celery import Celery
from celery.signals import worker_process_init

from app.core.config import get_settings
from app.core.logging import configure_logging

settings = get_settings()

celery = Celery("autoaudit", broker=settings.redis_url, backend=settings.redis_url, include=["app.workers.tasks"])
celery.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    task_acks_late=True,               # a crashed worker's task is redelivered...
    task_reject_on_worker_lost=True,
    worker_prefetch_multiplier=1,      # ...and one audit is taken at a time per process
    task_default_queue="audits",
    task_routes={"app.workers.tasks.*": {"queue": "audits"}},
    task_soft_time_limit=3 * 3600,
    task_time_limit=3 * 3600 + 300,
    result_expires=24 * 3600,
    broker_connection_retry_on_startup=True,
    broker_transport_options={"visibility_timeout": 4 * 3600},
    worker_hijack_root_logger=False,
    worker_redirect_stdouts=False,     # app logging writes JSON to the real stdout (see app.core.logging)
)

app = celery  # `celery -A app.workers.celery_app worker`


@worker_process_init.connect
def _init(**_kw):
    configure_logging(settings.log_level)
