"""A stage that exceeds its timeout is marked failed, dependants still run, and the pipeline does not wait for it."""
from __future__ import annotations

import threading
import time

from app.engine.pipeline import AuditContext, StageDef, run_pipeline


class Recorder:
    def __init__(self) -> None:
        self.updates: list[tuple[str, str, dict]] = []
        self.pcts: list[int] = []

    def stage_update(self, name, status, **kw):  # noqa: ANN001
        self.updates.append((name, status, kw))

    def progress(self, pct):  # noqa: ANN001
        self.pcts.append(pct)


def test_timed_out_stage_does_not_block_the_pipeline():
    release = threading.Event()

    def stuck(ctx):  # noqa: ANN001
        release.wait(30)  # far longer than its timeout
        return {}

    ran = []
    stages = [
        StageDef("slow", "Slow", stuck, timeout_s=1, retries=0, weight=1),
        StageDef("after", "After", lambda ctx: ran.append(1) or {}, soft_deps=("slow",), retries=0, weight=1),
    ]
    rec = Recorder()
    t0 = time.monotonic()
    try:
        result = run_pipeline(AuditContext(frameworks=[], reporter=rec), stages)
    finally:
        release.set()
    elapsed = time.monotonic() - t0

    assert elapsed < 10, f"pipeline waited for the stuck stage ({elapsed:.1f}s)"
    assert result == "completed_with_errors"
    assert ran == [1], "dependant of a timed-out stage still runs"
    failed = [kw for name, status, kw in rec.updates if name == "slow" and status == "failed"]
    assert failed and "timed out" in failed[0]["error"]
    assert 50 in rec.pcts, "progress advances when a stage times out"
