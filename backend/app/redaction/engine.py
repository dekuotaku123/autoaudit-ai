"""Secure redaction engine.

Replaces sensitive values with *stable* placeholders of the form
``[REDACTED:<type>:<id>]`` where ``<id>`` is an HMAC of the value keyed by the
server secret. The same secret therefore always maps to the same placeholder
(useful for correlating "this key is reused in 3 files") but the value cannot be
recovered from the placeholder.

Redaction happens in memory. Redacted text is the only form of repository
content that is ever stored in the database, embedded, logged, sent to the LLM,
or returned by the API.
"""
from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field

from app.core.security import keyed_hash
from app.redaction.patterns import PATTERNS, SecretPattern, validate_match


@dataclass
class RedactionSpan:
    start: int
    end: int
    kind: str
    placeholder: str


@dataclass
class RedactionResult:
    text: str
    spans: list[RedactionSpan] = field(default_factory=list)

    @property
    def count(self) -> int:
        return len(self.spans)

    @property
    def kinds(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for s in self.spans:
            out[s.kind] = out.get(s.kind, 0) + 1
        return out


@dataclass
class RedactionRule:
    """User-configurable additional redaction rule (regex; whole match is redacted)."""

    name: str
    pattern: str

    def compile(self) -> re.Pattern[str]:
        return re.compile(self.pattern)


class Redactor:
    def __init__(
        self,
        known_secrets: Iterable[str] = (),
        extra_rules: Iterable[RedactionRule] = (),
        include_pii: bool = True,
        patterns: list[SecretPattern] | None = None,
    ) -> None:
        self.patterns = [p for p in (patterns or PATTERNS) if include_pii or p.category != "pii"]
        # longest first so overlapping known values redact maximally
        self.known = sorted({s for s in known_secrets if s and len(s) >= 4}, key=len, reverse=True)
        self.extra = [(r.name, r.compile()) for r in extra_rules]

    def add_known_secrets(self, values: Iterable[str]) -> None:
        merged = set(self.known) | {v for v in values if v and len(v) >= 4}
        self.known = sorted(merged, key=len, reverse=True)

    @staticmethod
    def placeholder(kind: str, value: str) -> str:
        return f"[REDACTED:{kind}:{keyed_hash(value)}]"

    def _collect(self, text: str) -> list[tuple[int, int, str, str]]:
        found: list[tuple[int, int, str, str]] = []
        for p in self.patterns:
            if p.keywords and not any(k in text for k in p.keywords):
                continue
            for m in p.regex.finditer(text):
                g = p.value_group
                value = m.group(g)
                if not value or value.startswith("[REDACTED"):
                    continue
                if not validate_match(p, value):
                    continue
                found.append((m.start(g), m.end(g), p.id, value))
        for value in self.known:
            start = 0
            while True:
                idx = text.find(value, start)
                if idx < 0:
                    break
                found.append((idx, idx + len(value), "known_secret", value))
                start = idx + len(value)
        for name, rx in self.extra:
            for m in rx.finditer(text):
                if m.group(0):
                    found.append((m.start(), m.end(), f"custom_{name}", m.group(0)))
        return found

    def redact(self, text: str) -> RedactionResult:
        if not text:
            return RedactionResult(text or "")
        found = self._collect(text)
        if not found:
            return RedactionResult(text)
        # Secret spans take precedence over overlapping PII spans (keeps e.g. URL structure intact).
        pii_ids = {p.id for p in self.patterns if p.category == "pii"}
        secret_spans = [(s, e) for s, e, k, _ in found if k not in pii_ids]
        found = [f for f in found if f[2] not in pii_ids or not any(f[0] < e and s < f[1] for s, e in secret_spans)]
        # Merge overlaps: prefer the earliest start, then the longest span.
        found.sort(key=lambda t: (t[0], -(t[1] - t[0])))
        merged: list[tuple[int, int, str, str]] = []
        for item in found:
            if merged and item[0] < merged[-1][1]:
                last = merged[-1]
                if item[1] > last[1]:
                    merged[-1] = (last[0], item[1], last[2], text[last[0]:item[1]])
                continue
            merged.append(item)
        parts: list[str] = []
        spans: list[RedactionSpan] = []
        cursor = 0
        out_len = 0
        for start, end, kind, value in merged:
            parts.append(text[cursor:start])
            out_len += start - cursor
            ph = self.placeholder(kind, value)
            spans.append(RedactionSpan(out_len, out_len + len(ph), kind, ph))
            parts.append(ph)
            out_len += len(ph)
            cursor = end
        parts.append(text[cursor:])
        return RedactionResult("".join(parts), spans)

    def redact_text(self, text: str) -> str:
        return self.redact(text).text


_default: Redactor | None = None


def default_redactor() -> Redactor:
    global _default
    if _default is None:
        _default = Redactor()
    return _default


def contains_unredacted_secret(text: str, known_secrets: Iterable[str] = ()) -> bool:
    """Assertion helper used before outbound LLM calls and in tests."""
    for value in known_secrets:
        if value and len(value) >= 4 and value in text:
            return True
    for p in PATTERNS:
        if p.category != "secret":
            continue
        for m in p.regex.finditer(text):
            v = m.group(p.value_group)
            if v and not v.startswith("[REDACTED") and validate_match(p, v):
                return True
    return False
