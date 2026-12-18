"""PostgreSQL + pgvector vector store with incremental (content-hash based) embedding reuse."""
from __future__ import annotations

import uuid

from sqlalchemy import delete, func, select

from app.core.db import session_scope
from app.engine.types import Chunk
from app.models import IndexedChunk


class PgVectorStore:
    def __init__(self, snapshot_id: uuid.UUID, repository_id: uuid.UUID) -> None:
        self.snapshot_id = snapshot_id
        self.repository_id = repository_id
        self._reused_ids: set[str] = set()
        self._existing_cleared = False

    def _clear_snapshot(self) -> None:
        # idempotency: re-running indexing for the same snapshot replaces its chunks
        if not self._existing_cleared:
            with session_scope() as db:
                db.execute(delete(IndexedChunk).where(IndexedChunk.snapshot_id == self.snapshot_id))
            self._existing_cleared = True

    def reusable_embeddings(self, file_sha: str, model: str) -> list[Chunk] | None:
        """Chunks of an identical file (same sha256) already embedded with the same model for this repository."""
        with session_scope() as db:
            latest = db.execute(
                select(IndexedChunk.snapshot_id)
                .where(IndexedChunk.repository_id == self.repository_id, IndexedChunk.file_sha256 == file_sha,
                       IndexedChunk.embedding_model == model)
                .order_by(IndexedChunk.created_at.desc()).limit(1)
            ).scalar_one_or_none()
            if latest is None:
                return None
            rows = db.execute(
                select(IndexedChunk).where(IndexedChunk.snapshot_id == latest, IndexedChunk.file_sha256 == file_sha,
                                           IndexedChunk.embedding_model == model).order_by(IndexedChunk.start_line)
            ).scalars().all()
            return [self._to_chunk(r, with_embedding=True, new_id=True) for r in rows] or None

    @staticmethod
    def _to_chunk(r: IndexedChunk, with_embedding: bool = False, new_id: bool = False) -> Chunk:
        return Chunk(
            path=r.path, start_line=r.start_line, end_line=r.end_line, kind=r.kind, language=r.language, symbol=r.symbol,
            content=r.content_redacted, file_sha256=r.file_sha256, tags=list(r.tags or []), injection_suspected=r.injection_suspected,
            embedding=[float(x) for x in r.embedding] if with_embedding else None, embedding_model=r.embedding_model,
            id=None if new_id else str(r.id),
        )

    def add(self, chunks: list[Chunk]) -> None:
        self._clear_snapshot()
        rows = []
        for c in chunks:
            if c.embedding is None or c.embedding_model is None:
                continue
            cid = uuid.uuid4()
            c.id = str(cid)
            rows.append(IndexedChunk(
                id=cid, snapshot_id=self.snapshot_id, repository_id=self.repository_id, path=c.path, file_sha256=c.file_sha256,
                start_line=c.start_line, end_line=c.end_line, kind=c.kind[:30], symbol=(c.symbol or None) and c.symbol[:300],
                language=c.language, content_redacted=c.content, tags=c.tags, injection_suspected=c.injection_suspected,
                embedding_model=c.embedding_model, embedding=c.embedding,
            ))
        with session_scope() as db:
            for i in range(0, len(rows), 500):
                db.add_all(rows[i:i + 500])
                db.flush()

    def search(self, query: list[float], model: str, k: int, paths: set[str] | None = None) -> list[tuple[Chunk, float]]:
        with session_scope() as db:
            dist = IndexedChunk.embedding.cosine_distance(query)
            stmt = (select(IndexedChunk, dist.label("d")).where(IndexedChunk.snapshot_id == self.snapshot_id,
                                                                IndexedChunk.embedding_model == model)
                    .order_by(dist).limit(k))
            if paths:
                stmt = stmt.where(IndexedChunk.path.in_(paths))
            return [(self._to_chunk(r), 1.0 - float(d)) for r, d in db.execute(stmt).all()]

    def count(self) -> int:
        with session_scope() as db:
            return db.execute(select(func.count()).select_from(IndexedChunk).where(IndexedChunk.snapshot_id == self.snapshot_id)).scalar_one()
