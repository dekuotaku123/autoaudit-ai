"""Embedding providers.

* GeminiEmbedder  - Gemini embedding model via google-genai (output_dimensionality configurable).
* HashingEmbedder - deterministic local fallback (feature hashing of code identifiers + bigrams).
  It needs no network or API key, so retrieval keeps working in fallback/demo mode. It is a
  lexical model and is weaker than a neural embedder; the model name is stored with every
  vector and retrieval never compares vectors from different models.
"""
from __future__ import annotations

import hashlib
import logging
import math
import re
import time
from typing import Protocol

from app.core.config import get_settings

log = logging.getLogger(__name__)


class Embedder(Protocol):
    name: str
    dim: int

    def embed_documents(self, texts: list[str]) -> list[list[float]]: ...

    def embed_query(self, text: str) -> list[float]: ...


_TOKEN = re.compile(r"[A-Za-z_][A-Za-z0-9_]{1,40}")
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_STOP = {"the", "and", "for", "self", "this", "return", "import", "from", "def", "const", "let", "var", "function", "true",
         "false", "none", "null", "if", "else", "in", "is", "not", "of", "to", "a", "an", "with", "as", "or"}


def _tokens(text: str) -> list[str]:
    out = []
    for tok in _TOKEN.findall(text):
        parts = [p for p in re.split(r"_+", _CAMEL.sub("_", tok)) if p]
        for p in parts:
            p = p.lower()
            if len(p) > 1 and p not in _STOP:
                out.append(p)
    return out


class HashingEmbedder:
    def __init__(self, dim: int = 768) -> None:
        self.dim = dim
        self.name = f"local-hash-v1:{dim}"

    def _vec(self, text: str) -> list[float]:
        toks = _tokens(text)
        vec = [0.0] * self.dim
        feats: dict[str, float] = {}
        for t in toks:
            feats[t] = feats.get(t, 0.0) + 1.0
        for a, b in zip(toks, toks[1:]):
            k = f"{a} {b}"
            feats[k] = feats.get(k, 0.0) + 0.5
        for f, c in feats.items():
            h = hashlib.blake2b(f.encode(), digest_size=8).digest()
            idx = int.from_bytes(h[:4], "little") % self.dim
            sign = 1.0 if h[4] & 1 else -1.0
            vec[idx] += sign * (1.0 + math.log(c))
        norm = math.sqrt(sum(v * v for v in vec)) or 1.0
        return [v / norm for v in vec]

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        return [self._vec(t) for t in texts]

    def embed_query(self, text: str) -> list[float]:
        return self._vec(text)


def _outbound_safe(text: str) -> str:
    """Same last-line check LLM prompts get: chunks are already redacted, but never send a secret pattern out."""
    from app.redaction.engine import contains_unredacted_secret
    from app.redaction.patterns import scrub_text

    if contains_unredacted_secret(text):
        log.warning("embedding input contained an unredacted secret pattern; scrubbed before sending")
        return scrub_text(text)
    return text


class GeminiEmbedder:
    BATCH = 50

    def __init__(self, api_key: str, model: str, dim: int, timeout_s: int = 60) -> None:
        from google import genai
        from google.genai import types

        self._types = types
        self.client = genai.Client(api_key=api_key, http_options=types.HttpOptions(timeout=timeout_s * 1000))
        self.model = model
        self.dim = dim
        self.name = f"gemini:{model}:{dim}"

    def _embed(self, texts: list[str], task: str) -> list[list[float]]:
        out: list[list[float]] = []
        for i in range(0, len(texts), self.BATCH):
            batch = [_outbound_safe(t[:8000]) for t in texts[i:i + self.BATCH]]
            for attempt in range(4):
                try:
                    resp = self.client.models.embed_content(
                        model=self.model, contents=batch,
                        config=self._types.EmbedContentConfig(task_type=task, output_dimensionality=self.dim))
                    for e in resp.embeddings:
                        v = list(e.values)
                        n = math.sqrt(sum(x * x for x in v)) or 1.0
                        out.append([x / n for x in v])
                    break
                except Exception as exc:  # noqa: BLE001 - SDK raises several error types
                    if attempt == 3:
                        raise
                    wait = 2 ** attempt * 2
                    log.warning("embedding batch failed (%s); retrying in %ss", type(exc).__name__, wait)
                    time.sleep(wait)
        return out

    def embed_documents(self, texts: list[str]) -> list[list[float]]:
        return self._embed(texts, "RETRIEVAL_DOCUMENT")

    def embed_query(self, text: str) -> list[float]:
        return self._embed([text], "RETRIEVAL_QUERY")[0]


def get_embedder(force_local: bool = False) -> Embedder:
    s = get_settings()
    if not force_local and s.llm_enabled and s.gemini_api_key is not None:
        try:
            return GeminiEmbedder(s.gemini_api_key.get_secret_value(), s.gemini_embedding_model, s.embedding_dim, s.llm_timeout_s)
        except Exception as exc:  # noqa: BLE001
            log.warning("Gemini embedder unavailable (%s); using local hashing embedder", type(exc).__name__)
    return HashingEmbedder(s.embedding_dim)
