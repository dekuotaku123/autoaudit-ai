"""LLM client abstraction with Gemini implementation.

Features: configurable model, API key from environment only, structured JSON output, timeouts,
retry with exponential backoff (429/5xx/timeouts), process-wide rate limiting and concurrency
caps, token accounting, and a response cache (Redis when available, else in-process) keyed by a
hash of model + prompt. A pre-flight check refuses to send any text that still contains a
recognisable secret.
"""
from __future__ import annotations

import hashlib
import json
import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Protocol

from app.core.config import get_settings
from app.redaction.engine import contains_unredacted_secret

log = logging.getLogger(__name__)


class LLMError(RuntimeError):
    pass


class UnsafePromptError(LLMError):
    """Raised when a prompt still contains a detectable secret (never sent)."""


@dataclass
class LLMUsage:
    requests: int = 0
    cached: int = 0
    failures: int = 0
    prompt_tokens: int = 0
    output_tokens: int = 0
    blocked_unsafe: int = 0
    latency_ms: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def add(self, **kw: int) -> None:
        with self._lock:
            for k, v in kw.items():
                setattr(self, k, getattr(self, k) + v)

    def to_dict(self) -> dict:
        return {k: getattr(self, k) for k in ("requests", "cached", "failures", "prompt_tokens", "output_tokens",
                                              "blocked_unsafe", "latency_ms")}


class LLMClient(Protocol):
    model: str
    usage: LLMUsage

    def generate_json(self, system: str, prompt: str, schema: dict, known_secrets: list[str] | None = None) -> dict: ...


class _RateLimiter:
    """Simple process-wide limiter: max N concurrent calls and min interval between call starts."""

    def __init__(self, per_minute: int, concurrency: int) -> None:
        self.interval = 60.0 / max(per_minute, 1)
        self.sem = threading.BoundedSemaphore(max(concurrency, 1))
        self.lock = threading.Lock()
        self.next_at = 0.0

    def __enter__(self):
        self.sem.acquire()
        with self.lock:
            now = time.monotonic()
            wait = self.next_at - now
            self.next_at = max(now, self.next_at) + self.interval
        if wait > 0:
            time.sleep(wait)
        return self

    def __exit__(self, *exc):
        self.sem.release()


class _Cache:
    def __init__(self, ttl: int) -> None:
        self.ttl = ttl
        self.local: dict[str, tuple[float, str]] = {}
        self.redis = None
        try:
            import redis

            r = redis.Redis.from_url(get_settings().redis_url, socket_timeout=2, socket_connect_timeout=2)
            r.ping()
            self.redis = r
        except Exception:  # noqa: BLE001 - cache is optional
            self.redis = None

    def get(self, key: str) -> str | None:
        if self.redis is not None:
            try:
                v = self.redis.get(f"llmcache:{key}")
                return v.decode() if v else None
            except Exception:  # noqa: BLE001
                pass
        item = self.local.get(key)
        if item and item[0] > time.time():
            return item[1]
        return None

    def set(self, key: str, value: str) -> None:
        if self.redis is not None:
            try:
                self.redis.setex(f"llmcache:{key}", self.ttl, value)
                return
            except Exception:  # noqa: BLE001
                pass
        self.local[key] = (time.time() + self.ttl, value)


_limiter: _RateLimiter | None = None
_cache: _Cache | None = None


class GeminiClient:
    def __init__(self, api_key: str | None = None, model: str | None = None) -> None:
        from google import genai
        from google.genai import types

        global _limiter, _cache
        s = get_settings()
        key = api_key or (s.gemini_api_key.get_secret_value() if s.gemini_api_key else None)
        if not key:
            raise LLMError("GEMINI_API_KEY is not configured")
        self._types = types
        self.client = genai.Client(api_key=key, http_options=types.HttpOptions(timeout=s.llm_timeout_s * 1000))
        self.model = model or s.gemini_model
        self.max_retries = s.llm_max_retries
        self.usage = LLMUsage()
        if _limiter is None:
            _limiter = _RateLimiter(s.llm_requests_per_minute, s.llm_max_concurrency)
        if _cache is None:
            _cache = _Cache(s.llm_cache_ttl_s)
        self.limiter = _limiter
        self.cache = _cache

    def generate_json(self, system: str, prompt: str, schema: dict, known_secrets: list[str] | None = None) -> dict:
        if contains_unredacted_secret(prompt, known_secrets or []):
            self.usage.add(blocked_unsafe=1)
            raise UnsafePromptError("prompt contains an unredacted secret; request blocked")
        key = hashlib.sha256(f"{self.model}\n{system}\n{json.dumps(schema, sort_keys=True)}\n{prompt}".encode()).hexdigest()
        cached = self.cache.get(key)
        if cached:
            self.usage.add(cached=1)
            return json.loads(cached)
        config = self._types.GenerateContentConfig(
            system_instruction=system, temperature=0.1, response_mime_type="application/json", response_schema=schema,
            max_output_tokens=4096,
        )
        last: Exception | None = None
        for attempt in range(self.max_retries + 1):
            start = time.monotonic()
            try:
                with self.limiter:
                    resp = self.client.models.generate_content(model=self.model, contents=prompt, config=config)
                elapsed = int((time.monotonic() - start) * 1000)
                um = getattr(resp, "usage_metadata", None)
                self.usage.add(requests=1, latency_ms=elapsed,
                               prompt_tokens=int(getattr(um, "prompt_token_count", 0) or 0),
                               output_tokens=int(getattr(um, "candidates_token_count", 0) or 0))
                text = resp.text or ""
                data = json.loads(text)
                if not isinstance(data, dict):
                    raise LLMError("model returned non-object JSON")
                self.cache.set(key, json.dumps(data))
                return data
            except (json.JSONDecodeError, LLMError) as exc:
                last = exc
                self.usage.add(failures=1)
                log.warning("LLM returned invalid JSON (attempt %s)", attempt + 1)
            except Exception as exc:  # noqa: BLE001 - SDK error hierarchy varies by version
                last = exc
                self.usage.add(failures=1)
                code = getattr(exc, "code", None) or getattr(exc, "status_code", None)
                retryable = code in (429, 500, 502, 503, 504) or "timeout" in type(exc).__name__.lower() or code is None
                log.warning("LLM call failed (%s, code=%s, attempt %s)", type(exc).__name__, code, attempt + 1)
                if not retryable:
                    break
            if attempt < self.max_retries:
                time.sleep(min(30, 2 ** attempt * 2))
        raise LLMError(f"LLM request failed after retries: {type(last).__name__ if last else 'unknown'}")


def get_llm_client() -> LLMClient | None:
    s = get_settings()
    if not s.llm_enabled:
        return None
    try:
        return GeminiClient()
    except Exception as exc:  # noqa: BLE001
        log.warning("Gemini client unavailable (%s); deterministic mode", type(exc).__name__)
        return None
