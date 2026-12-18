"""AutoAudit.AI command-line interface (used by the GitHub Action and for local scans).

    python -m app.cli scan PATH --frameworks soc2,hipaa,iso27001 --out-dir autoaudit-report \
        --fail-on none --warn-on medium

The CLI runs the same engine as the server with an in-memory vector store. It never executes
code from the scanned repository. By default it never fails the build (fail-on=none); teams opt in.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

from app.core.config import get_settings
from app.core.logging import configure_logging
from app.engine.pipeline import STAGE_NAMES, AuditContext, run_pipeline
from app.engine.types import SEVERITY_RANK
from app.ingestion.inventory import build_inventory
from app.reporting.exporters import to_html, to_json, to_markdown, to_pdf

THRESHOLDS = ["critical", "high", "medium", "low", "none"]


class ConsoleReporter:
    def __init__(self, quiet: bool = False) -> None:
        self.quiet = quiet

    def stage_update(self, name, status, *, attempts=0, duration_ms=None, detail=None, error=None):  # noqa: ANN001
        if self.quiet or status in ("pending",):
            return
        extra = f" ({duration_ms} ms)" if duration_ms is not None else ""
        err = f" — {error}" if error else ""
        print(f"[autoaudit] {name:<20} {status}{extra}{err}", file=sys.stderr, flush=True)

    def progress(self, pct):  # noqa: ANN001
        pass


def evaluate_policy(report: dict, fail_on: str, warn_on: str) -> dict:
    by = report["executive_summary"]["by_severity"]

    def at_or_above(level: str) -> int:
        if level == "none":
            return 0
        return sum(n for s, n in by.items() if SEVERITY_RANK[s] >= SEVERITY_RANK[level] and s != "info")

    failing = at_or_above(fail_on)
    warning = at_or_above(warn_on)
    if fail_on != "none" and failing:
        return {"outcome": "fail", "reason": f"{failing} finding(s) at or above '{fail_on}' (fail-on threshold)", "fail_on": fail_on, "warn_on": warn_on}
    if warn_on != "none" and warning:
        return {"outcome": "warn", "reason": f"{warning} finding(s) at or above '{warn_on}' (warn-on threshold)", "fail_on": fail_on, "warn_on": warn_on}
    return {"outcome": "pass", "reason": "no findings at or above the configured thresholds", "fail_on": fail_on, "warn_on": warn_on}


def cmd_scan(args: argparse.Namespace) -> int:
    settings = get_settings()
    root = Path(args.path).resolve()
    if not root.is_dir():
        print(f"error: {root} is not a directory", file=sys.stderr)
        return 2
    frameworks = [f.strip() for f in args.frameworks.split(",") if f.strip()]
    if args.no_osv:
        settings.osv_enabled = False
    use_llm = not args.no_llm and settings.llm_enabled

    def ingest(ctx: AuditContext) -> dict:
        ctx.inventory = build_inventory(root, settings.max_file_size_kb, settings.max_file_count)
        ctx.root = str(root)
        return {"source": "local directory"}

    ctx = AuditContext(
        frameworks=frameworks, repository_name=args.name or root.name, commit_sha=args.commit or os.environ.get("GITHUB_SHA"),
        branch=args.branch or os.environ.get("GITHUB_HEAD_REF") or os.environ.get("GITHUB_REF_NAME"), settings=settings,
        reporter=ConsoleReporter(args.quiet), use_llm=use_llm, ingest_fn=ingest, audit_id=f"cli-{int(time.time())}",
    )
    started = time.monotonic()
    status = run_pipeline(ctx)
    if ctx.report is None:
        print(f"[autoaudit] audit {status}; no report produced", file=sys.stderr)
        return 3
    ctx.report["audit"]["status"] = status
    policy = evaluate_policy(ctx.report, args.fail_on, args.warn_on)
    ctx.report["policy"] = policy
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "autoaudit-report.json").write_bytes(to_json(ctx.report))
    (out / "autoaudit-report.html").write_text(to_html(ctx.report), encoding="utf-8")
    md = to_markdown(ctx.report, policy)
    (out / "autoaudit-summary.md").write_text(md, encoding="utf-8")
    if args.pdf:
        (out / "autoaudit-report.pdf").write_bytes(to_pdf(ctx.report))
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as fh:
            fh.write(md)
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        es = ctx.report["executive_summary"]
        with open(gh_out, "a", encoding="utf-8") as fh:
            fh.write(f"outcome={policy['outcome']}\ncritical={es['critical']}\nhigh={es['high']}\nmedium={es['medium']}\n"
                     f"total={es['total_findings']}\nreport-dir={out}\n")
    es = ctx.report["executive_summary"]
    print(f"[autoaudit] status={status} findings={es['total_findings']} critical={es['critical']} high={es['high']} "
          f"medium={es['medium']} low={es['low']} mode={ctx.report['audit']['analysis_mode']} "
          f"time={time.monotonic() - started:.1f}s policy={policy['outcome']}", file=sys.stderr)
    if policy["outcome"] == "fail":
        return 1
    return 0 if status != "failed" else 3


def main(argv: list[str] | None = None) -> int:
    configure_logging(os.environ.get("LOG_LEVEL", "WARNING"))
    parser = argparse.ArgumentParser(prog="autoaudit", description="AutoAudit.AI repository compliance scanner")
    sub = parser.add_subparsers(dest="cmd", required=True)
    scan = sub.add_parser("scan", help="scan a local directory")
    scan.add_argument("path")
    scan.add_argument("--frameworks", default="soc2,hipaa,iso27001")
    scan.add_argument("--out-dir", default="autoaudit-report")
    scan.add_argument("--fail-on", choices=THRESHOLDS, default="none", help="fail when findings at/above this severity exist (default: none)")
    scan.add_argument("--warn-on", choices=THRESHOLDS, default="medium")
    scan.add_argument("--name")
    scan.add_argument("--commit")
    scan.add_argument("--branch")
    scan.add_argument("--no-llm", action="store_true", help="deterministic mode even if GEMINI_API_KEY is set")
    scan.add_argument("--no-osv", action="store_true", help="skip the OSV.dev vulnerability lookup")
    scan.add_argument("--pdf", action="store_true")
    scan.add_argument("--quiet", action="store_true")
    args = parser.parse_args(argv)
    if args.cmd == "scan":
        return cmd_scan(args)
    return 2


if __name__ == "__main__":
    sys.exit(main())
