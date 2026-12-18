"""Hybrid retrieval of repository evidence for a control.

Score = cosine similarity (embedding of control query) + tag-overlap boost.
Chunks that contain a deterministic finding mapped to the control are always included first,
so the LLM sees the exact code the rules flagged.
"""
from __future__ import annotations

from app.compliance.controls import Control
from app.engine.types import Chunk, Issue
from app.indexing.embeddings import Embedder
from app.indexing.vector_store import VectorStore


def control_query(control: Control) -> str:
    return " ".join([control.title, control.description, control.detection, " ".join(control.evidence_tags).replace("_", " ")])


def _overlaps(chunk: Chunk, issue: Issue) -> bool:
    if issue.file_path != chunk.path or issue.start_line is None:
        return False
    return chunk.start_line <= issue.start_line <= chunk.end_line


def retrieve_for_control(control: Control, issues: list[Issue], store: VectorStore, embedder: Embedder, all_chunks: list[Chunk],
                         k: int = 6) -> list[tuple[Chunk, float, str]]:
    """Return [(chunk, score, reason)] ranked, de-duplicated by (path, start_line)."""
    results: list[tuple[Chunk, float, str]] = []
    seen: set[tuple[str, int]] = set()
    # 1) chunks containing mapped deterministic findings (most severe first)
    for issue in sorted(issues, key=lambda i: {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}[i.severity]):
        for ch in all_chunks:
            if _overlaps(ch, issue) and (ch.path, ch.start_line) not in seen:
                seen.add((ch.path, ch.start_line))
                results.append((ch, 1.0, f"contains finding {issue.rule_id}"))
                break
        if len(results) >= max(2, k // 2):
            break
    n_head = len(results)
    # 2) semantic + tag retrieval
    q = embedder.embed_query(control_query(control))
    tags = set(control.evidence_tags)
    for ch, sim in store.search(q, embedder.name, k * 4):
        if (ch.path, ch.start_line) in seen:
            continue
        boost = 0.08 * len(tags.intersection(ch.tags))
        results.append((ch, sim + boost, "semantic match" + (f" (+tags {', '.join(sorted(tags.intersection(ch.tags)))})" if boost else "")))
        seen.add((ch.path, ch.start_line))
    head = results[:n_head]
    rest = sorted(results[n_head:], key=lambda t: -t[1])
    return (head + rest)[:k]
