"""Structured logging with a last-line-of-defence secret scrubber.

Every log record passes through :class:`SecretScrubFilter`, which applies the same
deterministic secret patterns used by the redaction engine. Code should never log
secrets in the first place; this filter exists so that a mistake does not leak.
"""
from __future__ import annotations

import json
import logging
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
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    handler.addFilter(SecretScrubFilter())
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level.upper())
    for noisy in ("httpx", "httpcore", "urllib3", "google_genai"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    _configured = True
