"""Concurrent audit pipeline.

Stages form a DAG and run on a bounded thread pool (settings.stage_concurrency):

    ingestion ─┬─ metadata ───────────────┐
               ├─ secret_scan ─┐          │
               ├─ static_analysis ────────┤
               ├─ dependency_scan ────────┼─ compliance_mapping ─┐
               ├─ iac_scan ───────────────┘                      ├─ rag_analysis ─ validation ─ report
               └─ code_structure ─┴─ indexing ───────────────────┘

* hard dependencies must succeed (only `ingestion` is hard); soft dependencies only need to finish,
  so one scanner failing does not abort the audit (failure isolation)
* each stage has retries (transient errors), a timeout, and reports status/progress through a Reporter
* cancellation is cooperative: no new stages start, running stages poll ctx.cancelled()
* the engine is persistence-agnostic; the Celery worker supplies a DB-backed Reporter and the
  pgvector store, the CLI supplies an in-memory store and console reporter
"""
from __future__ import annotations

import logging
import time
import traceback
from collections.abc import Callable
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Protocol

from app.compliance.controls import Control, get_controls, load_frameworks
from app.compliance.mapping import assess_controls, coverage_summary, map_issues
from app.core.config import Settings, get_settings
from app.engine.dedup import deduplicate, fill_snippets
from app.engine.types import (
    SEVERITY_RANK, Chunk, ControlAssessment, Evidence, Issue, LLMFinding, ScannerRun, ValidationStatus,
)
from app.indexing.chunker import chunk_file
from app.indexing.embeddings import Embedder, HashingEmbedder, get_embedder
from app.indexing.structure import FileStructure, extract_structure
from app.indexing.vector_store import InMemoryVectorStore, VectorStore
from app.ingestion.inventory import Inventory
from app.rag.llm import LLMClient, LLMError, UnsafePromptError, get_llm_client
from app.rag.prompts import SYSTEM_INSTRUCTION, RESPONSE_SCHEMA, build_control_prompt
from app.rag.retriever import retrieve_for_control
from app.rag.validator import validate_llm_output
from app.redaction.engine import Redactor
from app.scanners import runner

log = logging.getLogger(__name__)


class CancelledError(RuntimeError):
    pass


class Reporter(Protocol):
    def stage_update(self, name: str, status: str, *, attempts: int = 0, duration_ms: int | None = None,
                     detail: dict | None = None, error: str | None = None) -> None: ...

    def progress(self, pct: int) -> None: ...


class NullReporter:
    def stage_update(self, name, status, **kw):  # noqa: ANN001
        log.info("stage %s -> %s", name, status)

    def progress(self, pct):  # noqa: ANN001
        pass


@dataclass
class StageDef:
    name: str
    label: str
    fn: Callable[["AuditContext"], dict]
    soft_deps: tuple[str, ...] = ()
    hard_deps: tuple[str, ...] = ()
    timeout_s: int = 600
    retries: int = 1
    weight: int = 1


@dataclass
class AuditContext:
    frameworks: list[str]
    root: str | None = None
    inventory: Inventory | None = None
    audit_id: str | None = None
    repository_name: str = "repository"
    commit_sha: str | None = None
    branch: str | None = None
    settings: Settings = field(default_factory=get_settings)
    reporter: Reporter = field(default_factory=NullReporter)
    vector_store: VectorStore = field(default_factory=InMemoryVectorStore)
    embedder: Embedder | None = None
    llm: LLMClient | None = None
    use_llm: bool = True
    cancel_check: Callable[[], bool] = lambda: False
    ingest_fn: Callable[["AuditContext"], dict] | None = None

    # results
    controls: list[Control] = field(default_factory=list)
    redactor: Redactor = field(default_factory=Redactor)
    known_secrets: list[str] = field(default_factory=list)
    scanner_runs: list[ScannerRun] = field(default_factory=list)
    secret_issues: list[Issue] = field(default_factory=list)
    static_issues: list[Issue] = field(default_factory=list)
    dependency_issues: list[Issue] = field(default_factory=list)
    iac_issues: list[Issue] = field(default_factory=list)
    repo_issues: list[Issue] = field(default_factory=list)
    evidence: list[Evidence] = field(default_factory=list)
    dependency_meta: dict = field(default_factory=dict)
    metadata: dict = field(default_factory=dict)
    structures: dict[str, FileStructure] = field(default_factory=dict)
    chunks: list[Chunk] = field(default_factory=list)
    issues: list[Issue] = field(default_factory=list)  # merged + de-duplicated
    mapping: dict[str, list[str]] = field(default_factory=dict)
    assessments: list[ControlAssessment] = field(default_factory=list)
    retrievals: dict[str, list[dict]] = field(default_factory=dict)
    llm_findings: list[LLMFinding] = field(default_factory=list)
    llm_meta: dict = field(default_factory=dict)
    security_events: list[dict] = field(default_factory=list)
    validation: dict = field(default_factory=dict)
    report: dict | None = None
    stage_status: dict[str, str] = field(default_factory=dict)
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def cancelled(self) -> bool:
        try:
            return bool(self.cancel_check())
        except Exception:  # noqa: BLE001
            return False

    def check_cancel(self) -> None:
        if self.cancelled():
            raise CancelledError("audit cancelled")

    def scan_ctx(self) -> runner.ScanContext:
        if not hasattr(self, "_scan_ctx"):
            s = self.settings
            assert self.root and self.inventory
            self._scan_ctx = runner.ScanContext(
                self.root, self.inventory, s.scanner_timeout_s, s.bandit_enabled, s.semgrep_enabled, s.gitleaks_enabled,
                s.osv_enabled, s.osv_api_url)
        return self._scan_ctx


# ---------------------------------------------------------------------------
# Stage implementations
# ---------------------------------------------------------------------------
def stage_ingestion(ctx: AuditContext) -> dict:
    detail = ctx.ingest_fn(ctx) if ctx.ingest_fn else {}
    if ctx.inventory is None:
        raise RuntimeError("ingestion produced no inventory")
    inv = ctx.inventory
    excluded: dict[str, int] = {}
    for f in inv.files:
        if f.excluded_reason:
            excluded[f.excluded_reason] = excluded.get(f.excluded_reason, 0) + 1
    detail.update({"files_total": len(inv.files), "files_analysable": len(inv.analysable()), "excluded": excluded,
                   "sensitive_files": sum(1 for f in inv.files if f.sensitive)})
    ctx.controls = get_controls(ctx.frameworks)
    return detail


def stage_metadata(ctx: AuditContext) -> dict:
    sc = ctx.scan_ctx()
    ctx.evidence = runner.collect_evidence(sc)
    ctx.repo_issues = runner.repo_level_checks(sc, ctx.evidence)
    inv = ctx.inventory
    assert inv is not None
    web = set()
    for f in sc.files(include_sensitive=False):
        if f.language in ("python", "javascript", "typescript"):
            m = runner.WEB_FRAMEWORK.search(sc.text(f.path))
            if m:
                web.add(next(g for g in m.groups() if g))
    ctx.metadata.update({
        "repository": ctx.repository_name, "commit_sha": ctx.commit_sha, "branch": ctx.branch,
        "languages": inv.languages, "tree_hash": inv.tree_hash, "web_frameworks": sorted(web),
        "file_count": len(inv.files), "analysable_files": len(inv.analysable()),
        "total_bytes": sum(f.size for f in inv.files),
        "has_dockerfile": any(runner.is_dockerfile(f.path) for f in inv.files),
        "has_ci": any(e.tag == "ci_cd" for e in ctx.evidence),
        "evidence_items": len(ctx.evidence),
    })
    return {"languages": inv.languages, "web_frameworks": sorted(web), "evidence_items": len(ctx.evidence),
            "repository_level_findings": len(ctx.repo_issues)}


def stage_secret_scan(ctx: AuditContext) -> dict:
    res = runner.scan_secrets(ctx.scan_ctx())
    ctx.secret_issues = res.issues
    ctx.known_secrets = res.known_secrets
    ctx.redactor.add_known_secrets(res.known_secrets)
    ctx.scanner_runs.extend(res.runs)
    return {"findings": len(res.issues), "distinct_secret_values": len(set(res.known_secrets)),
            "scanners": {r.scanner: r.status for r in res.runs}}


def stage_static(ctx: AuditContext) -> dict:
    res = runner.scan_static(ctx.scan_ctx())
    ctx.static_issues = res.issues
    ctx.scanner_runs.extend(res.runs)
    return {"findings": len(res.issues), "scanners": {r.scanner: r.status for r in res.runs},
            "errors": {r.scanner: r.error for r in res.runs if r.error}}


def stage_dependencies(ctx: AuditContext) -> dict:
    res, meta = runner.scan_dependencies(ctx.scan_ctx())
    ctx.dependency_issues = res.issues
    ctx.dependency_meta = meta
    ctx.scanner_runs.extend(res.runs)
    return {"findings": len(res.issues), "dependencies": meta["dependency_count"], "manifests": meta["manifests"],
            "osv_status": meta["osv_status"]}


def stage_iac(ctx: AuditContext) -> dict:
    res = runner.scan_infrastructure(ctx.scan_ctx())
    ctx.iac_issues = res.issues
    ctx.scanner_runs.extend(res.runs)
    return {"findings": len(res.issues)}


def stage_structure(ctx: AuditContext) -> dict:
    sc = ctx.scan_ctx()
    parsers: dict[str, int] = {}
    symbols = 0
    for f in sc.files(include_sensitive=False):
        if not f.indexable or f.language not in ("python", "javascript", "typescript", "terraform", "hcl"):
            continue
        ctx.check_cancel()
        fs = extract_structure(f.path, f.language, sc.text(f.path))
        ctx.structures[f.path] = fs
        parsers[fs.parser] = parsers.get(fs.parser, 0) + 1
        symbols += len(fs.symbols)
    return {"files_parsed": len(ctx.structures), "symbols": symbols, "parsers": parsers}


def stage_indexing(ctx: AuditContext) -> dict:
    sc = ctx.scan_ctx()
    if ctx.embedder is None:
        ctx.embedder = get_embedder(force_local=not ctx.use_llm)
    embedder = ctx.embedder
    new_chunks: list[Chunk] = []
    reused_files = 0
    reused_chunks: list[Chunk] = []
    files = [f for f in sc.files(include_sensitive=False) if f.indexable and f.language not in (None,)]
    for f in files:
        ctx.check_cancel()
        if f.sha256:
            prior = ctx.vector_store.reusable_embeddings(f.sha256, embedder.name)
            if prior:
                for c in prior:
                    c.path = f.path
                reused_chunks.extend(prior)
                reused_files += 1
                continue
        new_chunks.extend(chunk_file(f.path, f.language, sc.text(f.path), f.sha256, ctx.structures.get(f.path), ctx.redactor))
    fallback_reason = None
    if new_chunks:
        texts = [f"{c.path} {c.symbol or ''}\n{c.content}" for c in new_chunks]
        try:
            vectors = []
            for i in range(0, len(texts), 200):
                ctx.check_cancel()
                vectors.extend(embedder.embed_documents(texts[i:i + 200]))
        except CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - provider failure: fall back to local embeddings for the whole snapshot
            fallback_reason = f"{type(exc).__name__}"
            log.warning("embedding provider failed (%s); falling back to local hashing embedder", fallback_reason)
            embedder = ctx.embedder = HashingEmbedder(ctx.settings.embedding_dim)
            vectors = embedder.embed_documents(texts)
            reused_chunks = [c for c in reused_chunks if c.embedding_model == embedder.name]
        for c, v in zip(new_chunks, vectors):
            c.embedding = v
            c.embedding_model = embedder.name
    all_chunks = reused_chunks + new_chunks
    ctx.vector_store.add(all_chunks)
    ctx.chunks = all_chunks
    flagged = [c for c in all_chunks if c.injection_suspected]
    for c in flagged:
        ctx.security_events.append({"type": "prompt_injection_suspected", "file_path": c.path, "start_line": c.start_line,
                                    "end_line": c.end_line})
    return {"files_indexed": len(files), "files_reused": reused_files, "chunks": len(all_chunks), "new_chunks": len(new_chunks),
            "embedding_model": embedder.name, "embedding_fallback": fallback_reason, "injection_suspected_chunks": len(flagged)}


def stage_mapping(ctx: AuditContext) -> dict:
    all_issues = ctx.secret_issues + ctx.static_issues + ctx.dependency_issues + ctx.iac_issues + ctx.repo_issues
    ctx.issues = deduplicate(all_issues)
    ctx.mapping = map_issues(ctx.issues, ctx.controls)
    ctx.assessments = assess_controls(ctx.controls, ctx.issues, ctx.evidence, ctx.mapping)
    counts: dict[str, int] = {}
    for a in ctx.assessments:
        counts[a.status] = counts.get(a.status, 0) + 1
    return {"raw_findings": len(all_issues), "deduplicated_findings": len(ctx.issues), "controls": len(ctx.controls),
            "status_counts": counts, "unmapped_findings": sum(1 for v in ctx.mapping.values() if not v)}


def _merge_llm(assessment: ControlAssessment, resp, findings: list[LLMFinding]) -> None:
    verified_weak = [f for f in findings if f.validation_status == ValidationStatus.VERIFIED_CITATION.value and f.status == "potentially_non_compliant"]
    verified_impl = [f for f in findings if f.validation_status == ValidationStatus.VERIFIED_CITATION.value and f.status == "evidence_of_implementation"]
    rejected = [f for f in findings if f.validation_status == ValidationStatus.REJECTED.value]
    note = f" LLM review: {resp.summary.strip()[:600]}"
    if resp.control_status == "potentially_non_compliant" and verified_weak and assessment.status != "potentially_non_compliant":
        assessment.status = "potentially_non_compliant"
        assessment.assessed_by = "deterministic+llm"
        assessment.confidence = "low"
        assessment.rationale = f"LLM identified {len(verified_weak)} citation-verified weakness(es); requires human verification." + note
    elif resp.control_status == "evidence_of_implementation" and verified_impl and assessment.status == "requires_human_verification":
        assessment.status = "evidence_of_implementation"
        assessment.assessed_by = "deterministic+llm"
        assessment.confidence = "low"
        assessment.rationale = f"LLM cited {len(verified_impl)} verified implementation evidence item(s); requires human verification." + note
    else:
        if resp.control_status in ("potentially_non_compliant", "evidence_of_implementation") and not (verified_weak or verified_impl):
            note += " (LLM status claim not adopted: no citation could be verified.)"
        assessment.rationale += note
        if assessment.assessed_by == "deterministic":
            assessment.assessed_by = "deterministic (llm reviewed)"
    assessment.llm_validation = ("rejected_unsupported" if rejected and not (verified_weak or verified_impl)
                                 else "verified" if (verified_weak or verified_impl) else
                                 "insufficient_evidence" if resp.insufficient_evidence else "no_additional_findings")


def stage_rag(ctx: AuditContext) -> dict:
    s = ctx.settings
    if ctx.embedder is None:
        ctx.embedder = get_embedder(force_local=True)
    if ctx.use_llm and ctx.llm is None:
        ctx.llm = get_llm_client()
    by_id = {a.control_id: a for a in ctx.assessments}
    issue_by_fp = {i.fingerprint: i for i in ctx.issues}
    control_issues: dict[str, list[Issue]] = {}
    for fp, cids in ctx.mapping.items():
        for cid in cids:
            control_issues.setdefault(cid, []).append(issue_by_fp[fp])
    candidates = [c for c in ctx.controls if c.assessability in ("automatic", "partial")]
    # prioritise controls with findings, then automatic over partial
    candidates.sort(key=lambda c: (-len(control_issues.get(c.id, [])), c.assessability != "automatic"))
    line_counts = {f.path: f.line_count for f in ctx.inventory.files} if ctx.inventory else {}

    # Retrieval runs for every assessable control (works without an LLM).
    retrieved: dict[str, list] = {}
    if ctx.chunks:
        for c in candidates:
            ctx.check_cancel()
            hits = retrieve_for_control(c, control_issues.get(c.id, []), ctx.vector_store, ctx.embedder, ctx.chunks, k=s.llm_context_chunks)
            retrieved[c.id] = hits
            ctx.retrievals[c.id] = [{"file_path": ch.path, "start_line": ch.start_line, "end_line": ch.end_line,
                                     "symbol": ch.symbol, "score": round(score, 4), "reason": reason} for ch, score, reason in hits]

    mode = "gemini" if ctx.llm is not None else "deterministic"
    meta: dict[str, Any] = {"mode": mode, "controls_retrieved": len(retrieved), "controls_analysed": 0, "llm_findings": 0,
                            "verified": 0, "rejected": 0, "errors": 0, "blocked_unsafe": 0, "schema_failures": 0}
    if ctx.llm is None:
        meta["reason"] = "LLM disabled or GEMINI_API_KEY not configured; deterministic assessment only"
        ctx.llm_meta = meta
        return meta
    targets = [c for c in candidates if c.id in retrieved and retrieved[c.id]][: s.llm_max_controls_per_audit]

    def analyse(control: Control) -> tuple[Control, Any, list[LLMFinding], str | None]:
        ctx.check_cancel()
        hits = retrieved[control.id]
        prompt = build_control_prompt(control, [h[0] for h in hits], control_issues.get(control.id, []), s.llm_max_context_chars)
        try:
            data = ctx.llm.generate_json(SYSTEM_INSTRUCTION, prompt.text, RESPONSE_SCHEMA, ctx.known_secrets)
        except UnsafePromptError:
            return control, None, [], "blocked_unsafe"
        except LLMError as exc:
            return control, None, [], f"llm_error:{exc}"
        resp, findings, err = validate_llm_output(data, control.id, control.framework, prompt.blocks, line_counts)
        if err:
            return control, None, [], f"schema:{err}"
        return control, resp, findings, None

    with ThreadPoolExecutor(max_workers=max(1, s.llm_max_concurrency)) as pool:
        for control, resp, findings, err in pool.map(analyse, targets):
            meta["controls_analysed"] += 1
            if err:
                key = "blocked_unsafe" if err == "blocked_unsafe" else "schema_failures" if err.startswith("schema") else "errors"
                meta[key] += 1
                by_id[control.id].llm_validation = "llm_unavailable" if key == "errors" else key
                continue
            if resp.suspected_prompt_injection:
                ctx.security_events.append({"type": "llm_reported_prompt_injection", "control_id": control.id})
            _merge_llm(by_id[control.id], resp, findings)
            ctx.llm_findings.extend(findings)
            meta["llm_findings"] += len(findings)
            meta["verified"] += sum(1 for f in findings if f.validation_status == ValidationStatus.VERIFIED_CITATION.value)
            meta["rejected"] += sum(1 for f in findings if f.validation_status == ValidationStatus.REJECTED.value)
    meta["usage"] = ctx.llm.usage.to_dict()
    meta["model"] = ctx.llm.model
    ctx.llm_meta = meta
    return meta


def stage_validation(ctx: AuditContext) -> dict:
    assert ctx.inventory is not None
    stats = fill_snippets(ctx.issues, ctx.inventory, ctx.redactor)
    # LLM findings that duplicate a deterministic finding on the same lines are folded into it.
    folded = 0
    kept: list[LLMFinding] = []
    for f in ctx.llm_findings:
        c = f.citations[0] if f.citations else None
        dup = None
        if c and f.validation_status == ValidationStatus.VERIFIED_CITATION.value:
            for i in ctx.issues:
                if i.file_path == c.file_path and i.start_line and c.start_line <= i.start_line <= c.end_line + 1:
                    dup = i
                    break
        if dup is not None and f.status == "potentially_non_compliant":
            dup.extra["llm_corroborated"] = True
            folded += 1
            continue
        kept.append(f)
    ctx.llm_findings = kept
    stats.update({"llm_folded_into_deterministic": folded, "llm_kept": len(kept),
                  "llm_rejected": sum(1 for f in kept if f.validation_status == ValidationStatus.REJECTED.value)})
    ctx.validation = stats
    return stats


def stage_report(ctx: AuditContext) -> dict:
    from app.reporting.builder import build_report_from_context

    ctx.report = build_report_from_context(ctx)
    s = ctx.report["executive_summary"]
    return {"total_findings": s["total_findings"], "by_severity": s["by_severity"]}


STAGES: list[StageDef] = [
    StageDef("ingestion", "Repository ingestion", stage_ingestion, timeout_s=900, retries=1, weight=10),
    StageDef("metadata", "Metadata & evidence extraction", stage_metadata, hard_deps=("ingestion",), weight=5),
    StageDef("secret_scan", "Secret scanning", stage_secret_scan, hard_deps=("ingestion",), weight=10),
    StageDef("static_analysis", "Static analysis", stage_static, hard_deps=("ingestion",), timeout_s=900, weight=15),
    StageDef("dependency_scan", "Dependency scanning", stage_dependencies, hard_deps=("ingestion",), weight=8),
    StageDef("iac_scan", "Infrastructure configuration", stage_iac, hard_deps=("ingestion",), weight=5),
    StageDef("code_structure", "Code structure extraction", stage_structure, hard_deps=("ingestion",), weight=5),
    StageDef("indexing", "Repository indexing", stage_indexing, hard_deps=("ingestion",), soft_deps=("code_structure", "secret_scan"),
             timeout_s=1200, weight=12),
    StageDef("compliance_mapping", "Compliance control mapping", stage_mapping, hard_deps=("ingestion",),
             soft_deps=("metadata", "secret_scan", "static_analysis", "dependency_scan", "iac_scan"), retries=0, weight=5),
    StageDef("rag_analysis", "RAG / LLM analysis", stage_rag, hard_deps=("compliance_mapping",), soft_deps=("indexing",),
             timeout_s=1800, retries=0, weight=15),
    StageDef("validation", "Finding validation", stage_validation, hard_deps=("compliance_mapping",), soft_deps=("rag_analysis",),
             retries=0, weight=5),
    StageDef("report", "Report generation", stage_report, hard_deps=("validation",), retries=1, weight=5),
]
STAGE_NAMES = [s.name for s in STAGES]
CRITICAL_STAGES = {"ingestion", "compliance_mapping", "validation", "report"}


def run_pipeline(ctx: AuditContext, stages: list[StageDef] | None = None) -> str:
    """Execute all stages. Returns final status: completed | completed_with_errors | failed | cancelled."""
    stages = stages or STAGES
    s = ctx.settings
    by_name = {st.name: st for st in stages}
    status: dict[str, str] = {st.name: "pending" for st in stages}
    ctx.stage_status = status
    total_weight = sum(st.weight for st in stages)
    done_weight = 0
    for st in stages:
        ctx.reporter.stage_update(st.name, "pending")

    def runnable(st: StageDef) -> str | None:
        """'run' | 'skip' | None(wait)"""
        for d in st.hard_deps:
            if status[d] in ("pending", "running"):
                return None
            if status[d] != "completed":
                return "skip"
        for d in st.soft_deps:
            if status[d] in ("pending", "running"):
                return None
        return "run"

    def execute(st: StageDef) -> tuple[dict, int]:
        attempts = 0
        last_exc: BaseException | None = None
        retries = min(st.retries, s.stage_retries)
        while attempts <= retries:
            attempts += 1
            ctx.check_cancel()
            try:
                return st.fn(ctx) or {}, attempts
            except CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                last_exc = exc
                log.warning("stage %s attempt %s failed: %s", st.name, attempts, type(exc).__name__)
                if attempts <= retries:
                    time.sleep(min(10, 2 ** attempts))
        assert last_exc is not None
        raise StageFailure(last_exc, attempts)

    running: dict[Future, tuple[StageDef, float]] = {}
    # Not a `with` block: its exit would join every thread, including a timed-out stage that is still stuck.
    pool = ThreadPoolExecutor(max_workers=max(1, s.stage_concurrency), thread_name_prefix="audit-stage")
    try:
        while True:
            if ctx.cancelled():
                for st in stages:
                    if status[st.name] == "pending":
                        status[st.name] = "cancelled"
                        ctx.reporter.stage_update(st.name, "cancelled")
            else:
                for st in stages:
                    if status[st.name] != "pending":
                        continue
                    decision = runnable(st)
                    if decision == "skip":
                        status[st.name] = "skipped"
                        ctx.reporter.stage_update(st.name, "skipped", error="a required upstream stage did not complete")
                        done_weight += st.weight
                    elif decision == "run":
                        status[st.name] = "running"
                        ctx.reporter.stage_update(st.name, "running")
                        running[pool.submit(execute, st)] = (st, time.monotonic())
            if not running:
                if all(v != "pending" for v in status.values()) or ctx.cancelled():
                    break
                # nothing running but pending stages remain -> they will be skipped next loop
                continue
            finished, _ = wait(list(running), timeout=1.0, return_when=FIRST_COMPLETED)
            now = time.monotonic()
            for fut, (st, started) in list(running.items()):
                if fut in finished:
                    del running[fut]
                    dur = int((now - started) * 1000)
                    try:
                        detail, attempts = fut.result()
                        status[st.name] = "completed"
                        ctx.reporter.stage_update(st.name, "completed", attempts=attempts, duration_ms=dur, detail=detail)
                    except CancelledError:
                        status[st.name] = "cancelled"
                        ctx.reporter.stage_update(st.name, "cancelled", duration_ms=dur)
                    except StageFailure as sf:
                        status[st.name] = "failed"
                        log.error("stage %s failed: %s", st.name, "".join(traceback.format_exception_only(type(sf.exc), sf.exc)).strip())
                        ctx.reporter.stage_update(st.name, "failed", attempts=sf.attempts, duration_ms=dur,
                                                  error=f"{type(sf.exc).__name__}: {str(sf.exc)[:300]}")
                    done_weight += st.weight
                    ctx.reporter.progress(int(100 * done_weight / total_weight))
                elif now - started > st.timeout_s:
                    # thread cannot be killed; its result is ignored and dependants proceed (subprocesses have own timeouts)
                    del running[fut]
                    status[st.name] = "failed"
                    ctx.reporter.stage_update(st.name, "failed", duration_ms=int((now - started) * 1000),
                                              error=f"timed out after {st.timeout_s}s")
                    done_weight += st.weight
                    ctx.reporter.progress(int(100 * done_weight / total_weight))
    finally:
        # Return as soon as the schedule is decided; an abandoned (timed-out) thread finishes on its own and its result is ignored.
        pool.shutdown(wait=False, cancel_futures=True)
    if ctx.cancelled() or any(v == "cancelled" for v in status.values()):
        return "cancelled"
    if any(status[n] != "completed" for n in CRITICAL_STAGES if n in status):
        return "failed"
    if any(v != "completed" for v in status.values()):
        return "completed_with_errors"
    ctx.reporter.progress(100)
    return "completed"


class StageFailure(Exception):
    def __init__(self, exc: BaseException, attempts: int) -> None:
        super().__init__(str(exc))
        self.exc = exc
        self.attempts = attempts


def frameworks_available() -> list[str]:
    return list(load_frameworks().keys())


__all__ = ["AuditContext", "run_pipeline", "STAGES", "STAGE_NAMES", "coverage_summary", "SEVERITY_RANK", "frameworks_available"]
