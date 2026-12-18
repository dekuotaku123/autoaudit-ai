"""Vector store abstraction: in-memory (CLI/tests) and PostgreSQL+pgvector (server)."""
from __future__ import annotations

import uuid
from typing import Protocol

import numpy as np

from app.engine.types import Chunk


class VectorStore(Protocol):
    def reusable_embeddings(self, file_sha: str, model: str) -> list[Chunk] | None: ...

    def add(self, chunks: list[Chunk]) -> None: ...

    def search(self, query: list[float], model: str, k: int, paths: set[str] | None = None) -> list[tuple[Chunk, float]]: ...

    def count(self) -> int: ...


class InMemoryVectorStore:
    def __init__(self) -> None:
        self.chunks: list[Chunk] = []
        self._matrix: np.ndarray | None = None

    def reusable_embeddings(self, file_sha: str, model: str) -> list[Chunk] | None:
        return None

    def add(self, chunks: list[Chunk]) -> None:
        for c in chunks:
            c.id = c.id or str(uuid.uuid4())
        self.chunks.extend(c for c in chunks if c.embedding is not None)
        self._matrix = None

    def search(self, query: list[float], model: str, k: int, paths: set[str] | None = None) -> list[tuple[Chunk, float]]:
        cands = [c for c in self.chunks if c.embedding_model == model and (paths is None or c.path in paths)]
        if not cands:
            return []
        m = np.asarray([c.embedding for c in cands], dtype=np.float32)
        q = np.asarray(query, dtype=np.float32)
        sims = m @ q
        order = np.argsort(-sims)[:k]
        return [(cands[i], float(sims[i])) for i in order]

    def count(self) -> int:
        return len(self.chunks)

    def all_chunks(self) -> list[Chunk]:
        return list(self.chunks)
