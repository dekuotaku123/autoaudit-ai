"""Secrets never leave through log tracebacks or embedding requests."""
from __future__ import annotations

import json
import logging
import sys

AWS_KEY = "AKIAZ7DUMMYTESTKEY01"  # dummy value planted in the sample repository


def test_log_tracebacks_are_scrubbed():
    from app.core.logging import JsonFormatter

    try:
        raise RuntimeError(f"connect failed with key {AWS_KEY}")
    except RuntimeError:
        record = logging.LogRecord("t", logging.ERROR, __file__, 1, "boom", None, sys.exc_info())
    out = json.loads(JsonFormatter().format(record))
    assert "RuntimeError" in out["exc"]
    assert AWS_KEY not in out["exc"]


def test_embedding_inputs_are_scrubbed():
    from app.indexing.embeddings import _outbound_safe

    clean = "def handler(request):\n    return ok\n"
    assert _outbound_safe(clean) == clean
    leaked = f'AWS_ACCESS_KEY_ID = "{AWS_KEY}"\n'
    assert AWS_KEY not in _outbound_safe(leaked)


def test_access_log_masks_oauth_code_and_state():
    from app.core.logging import AccessLogQueryFilter

    rec = logging.LogRecord("uvicorn.access", logging.INFO, __file__, 1, '%s - "%s %s HTTP/%s" %d', (
        "1.2.3.4:0", "GET", "/api/github/callback?code=abc123secret&iss=https%3A%2F%2Fgithub.com&state=xyz.nonce.mac", "1.1", 302), None)
    AccessLogQueryFilter().filter(rec)
    line = rec.getMessage()
    assert "abc123secret" not in line and "xyz.nonce.mac" not in line
    assert "code=[REDACTED]" in line and "iss=https" in line
