"""Structured logging with a last-line-of-defence secret scrubber.

Every log record passes through :class:`SecretScrubFilter`, which applies the same
deterministic secret patterns used by the redaction engine. Code should never log
secrets in the first place; this filter exists so that a mistake does not leak.
"""
from __future__ import annotations

import json
import logging
import re
import sys
from datetime import datetime, timezone


class SecretScrubFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:  # noqa: A003
        from app.redaction.patterns import scrub_text  # local import avoids cycles

        try:
            msg = record.getMessage()
        except Exception:  # pragma: no cover - malformed format args
            return True
        cleaned = scrub_text(msg)
        if cleaned != msg:
            record.msg = cleaned
            record.args = None
        return True


_SENSITIVE_QUERY = re.compile(r"(?i)\b(code|state|token|access_token|password)=[^&\s\"]+")


class AccessLogQueryFilter(logging.Filter):
    """Masks OAuth codes/state and similar values in uvicorn's access log (the request line includes the query string)."""

    def filter(self, record: logging.LogRecord) -> bool:  # noqa: A003
        if isinstance(record.args, tuple) and len(record.args) >= 3 and isinstance(record.args[2], str):
            args = list(record.args)
            args[2] = _SENSITIVE_QUERY.sub(r"\1=[REDACTED]", args[2])
            record.args = tuple(args)
        return True


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        for key in ("audit_id", "stage", "user_id", "org_id"):
            if hasattr(record, key):
                payload[key] = getattr(record, key)
        if record.exc_info:
            from app.redaction.patterns import scrub_text  # tracebacks bypass the filter, which only sees the message

            payload["exc"] = scrub_text(self.formatException(record.exc_info))
        return json.dumps(payload, default=str)


_configured = False


def configure_logging(level: str = "INFO") -> None:
    global _configured
    if _configured:
        return
    # sys.__stdout__: Celery replaces sys.stdout in worker processes with a proxy that loops back into logging
    handler = logging.StreamHandler(sys.__stdout__ or sys.stdout)
    handler.setFormatter(JsonFormatter())
    handler.addFilter(SecretScrubFilter())
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level.upper())
    logging.getLogger("uvicorn.access").addFilter(AccessLogQueryFilter())
    for noisy in ("httpx", "httpcore", "urllib3", "google_genai"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    _configured = True
