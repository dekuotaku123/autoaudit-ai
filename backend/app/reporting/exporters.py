"""Report exporters: JSON, HTML (Jinja2, autoescaped), PDF (ReportLab) and Markdown (PR summaries)."""
from __future__ import annotations

import io
import json
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    KeepTogether, PageBreak, Paragraph, Preformatted, SimpleDocTemplate, Spacer, Table, TableStyle,
)
from xml.sax.saxutils import escape

_env = Environment(loader=FileSystemLoader(str(Path(__file__).parent / "templates")),
                   autoescape=select_autoescape(["html", "j2"]), trim_blocks=True, lstrip_blocks=True)

SEV_COLORS = {"critical": colors.HexColor("#b91c1c"), "high": colors.HexColor("#ea580c"), "medium": colors.HexColor("#ca8a04"),
              "low": colors.HexColor("#2563eb"), "info": colors.HexColor("#64748b")}


def to_json(report: dict) -> bytes:
    return json.dumps(report, indent=2, default=str).encode()


def to_html(report: dict) -> str:
    return _env.get_template("report.html.j2").render(report=report, es=report["executive_summary"])


def _p(text, style) -> Paragraph:
    return Paragraph(escape(str(text or "")), style)


def to_pdf(report: dict) -> bytes:
    buf = io.BytesIO()
    es = report["executive_summary"]
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=16 * mm, rightMargin=16 * mm, topMargin=16 * mm, bottomMargin=16 * mm,
                            title=f"AutoAudit.AI report - {es['repository']}", author="AutoAudit.AI")
    ss = getSampleStyleSheet()
    body = ParagraphStyle("body", parent=ss["BodyText"], fontSize=9, leading=12, alignment=TA_LEFT)
    small = ParagraphStyle("small", parent=body, fontSize=7.5, leading=10, textColor=colors.HexColor("#475569"))
    h1 = ParagraphStyle("h1", parent=ss["Heading1"], fontSize=17, spaceAfter=4)
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], fontSize=13, spaceBefore=10, spaceAfter=6, keepWithNext=1)
    h3 = ParagraphStyle("h3", parent=ss["Heading3"], fontSize=10, spaceBefore=6, spaceAfter=3, keepWithNext=1)
    code = ParagraphStyle("code", parent=body, fontName="Courier", fontSize=7, leading=8.5, backColor=colors.HexColor("#f1f5f9"))
    warn = ParagraphStyle("warn", parent=body, backColor=colors.HexColor("#fffbeb"), borderColor=colors.HexColor("#fde68a"),
                          borderWidth=0.5, borderPadding=5, fontSize=8, leading=11)
    grid = TableStyle([("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cbd5e1")), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
                       ("FONTSIZE", (0, 0), (-1, -1), 8), ("VALIGN", (0, 0), (-1, -1), "TOP")])

    story = [
        _p(f"AutoAudit.AI {report['tool']['version']} · generated {report['generated_at']}", small),
        _p(f"Compliance audit report: {es['repository']}", h1),
        _p(f"Commit {es.get('commit_sha') or 'n/a'} · frameworks: {', '.join(es['frameworks'])} · mode: {report['audit']['analysis_mode']}", small),
        Spacer(1, 6), _p("Important: " + report["disclaimer"], warn), Spacer(1, 8),
        _p("Executive summary", h2),
    ]
    t = Table([["Total", "Critical", "High", "Medium", "Low", "Info"],
               [es["total_findings"], es["critical"], es["high"], es["medium"], es["low"], es["info"]]], hAlign="LEFT")
    t.setStyle(grid)
    story += [t, Spacer(1, 4), _p(f"{es['suppressed_or_rejected']} suppressed/rejected finding(s) excluded; "
                                  f"{es['requires_human_review']} flagged for human review.", small), _p("Assessment limitations", h3)]
    story += [_p("• " + l, small) for l in es["assessment_limitations"]]

    story.append(_p("Framework summary", h2))
    rows = [["Framework", "Controls", "Assessable", "Pot. non-compliant", "Evidence", "Human verif.", "Not assessable", "Evidence cov."]]
    for fw in report["frameworks"]:
        cv = fw["coverage"]
        rows.append([fw["name"], cv["total_controls"], f"{fw['controls_assessed']} ({cv['automated_coverage_pct']}%)",
                     fw["controls_with_findings"], cv["evidence_of_implementation"], fw["controls_requiring_human_verification"],
                     fw["controls_not_assessable"], f"{cv['evidence_coverage_pct']}%"])
    t = Table(rows, hAlign="LEFT", repeatRows=1)
    t.setStyle(grid)
    story.append(t)
    if report["frameworks"]:
        d = report["frameworks"][0]["coverage"]["definitions"]
        story.append(_p(f"Coverage definitions: {d['automated_coverage_pct']} {d['evidence_coverage_pct']}", small))

    story.append(_p("Remediation priorities", h2))
    story.append(_p(report["remediation_plan"]["model"]["description"], small))
    for tier, label in (("fix_now", "Fix now"), ("plan", "Plan"), ("backlog", "Backlog")):
        items = report["remediation_plan"]["tiers"][tier]
        story.append(_p(f"{label} ({len(items)})", h3))
        if items:
            rows = [["ID", "Severity", "Finding", "Location"]] + [
                [i["id"], i["severity"], Paragraph(escape(i["title"][:120]), small),
                 Paragraph(escape(f"{i['file_path'] or ''}{':' + str(i['start_line']) if i['start_line'] else ''}"), small)] for i in items[:30]]
            t = Table(rows, colWidths=[16 * mm, 18 * mm, 80 * mm, 64 * mm], hAlign="LEFT", repeatRows=1)
            t.setStyle(grid)
            story.append(t)

    story += [PageBreak(), _p("Control assessments (automatically / partially assessable)", h2)]
    for fw in report["frameworks"]:
        story.append(_p(fw["name"], h3))
        rows = [["Control", "Title", "Status", "Rationale"]]
        for c in report["control_assessments"]:
            if c["framework"] == fw["id"] and c["assessability"] in ("automatic", "partial"):
                rows.append([c["ref"], Paragraph(escape(c["title"]), small), Paragraph(escape(c["status"].replace("_", " ")), small), Paragraph(escape(c["rationale"][:500]), small)])
        t = Table(rows, colWidths=[24 * mm, 45 * mm, 32 * mm, 77 * mm], hAlign="LEFT", repeatRows=1)
        t.setStyle(grid)
        story.append(t)

    story += [PageBreak(), _p("Detailed findings", h2)]
    for f in [f for f in report["findings"] if not f["suppressed"]][:300]:
        loc = f"{f['file_path'] or 'repository'}{':' + str(f['start_line']) if f['start_line'] else ''}"
        ctrls = ", ".join(f"{c['framework'].upper()} {c['ref']}" for c in f["controls"]) or "-"
        block = [
            Paragraph(f"<font color='{SEV_COLORS[f['severity']].hexval()}'><b>[{f['severity'].upper()}]</b></font> "
                      f"<b>{escape(f['id'])} · {escape(f['title'])}</b>", body),
            _p(f"{loc} · {f['rule_id']} · {', '.join(f['sources'])} · confidence {f['confidence']} · {f['validation_status']}", small),
            _p(f"Controls: {ctrls}", small), _p(f["description"], body),
        ]
        if f.get("evidence_snippet"):
            block.append(Preformatted(f["evidence_snippet"][:1800], code, maxLineLength=110))
        if f.get("impact"):
            block.append(_p("Impact: " + f["impact"], body))
        block.append(_p("Remediation: " + (f["remediation"] or ""), body))
        block.append(Spacer(1, 6))
        story.append(KeepTogether(block))

    story.append(_p("Scanner execution", h2))
    rows = [["Scanner", "Status", "Version", "Results", "Duration", "Note"]] + [
        [s["scanner"], s["status"], (s["version"] or "")[:30], s["issue_count"], f"{s['duration_ms']} ms", Paragraph(escape(s["error"] or ""), small)]
        for s in report["scanners"]]
    t = Table(rows, hAlign="LEFT", repeatRows=1)
    t.setStyle(grid)
    story.append(t)

    def _footer(canvas, _doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#64748b"))
        canvas.drawString(16 * mm, 9 * mm, "AutoAudit.AI — compliance assistance only; not a certification or audit opinion.")
        canvas.drawRightString(A4[0] - 16 * mm, 9 * mm, f"Page {_doc.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return buf.getvalue()


def to_markdown(report: dict, policy_result: dict | None = None, max_items: int = 15) -> str:
    es = report["executive_summary"]
    lines = ["## AutoAudit.AI compliance scan", ""]
    if policy_result:
        icon = {"pass": "✅", "warn": "⚠️", "fail": "❌"}[policy_result["outcome"]]
        lines += [f"**Policy result: {icon} {policy_result['outcome'].upper()}** — {policy_result['reason']}", ""]
    lines += [f"Repository `{es['repository']}` · commit `{(es.get('commit_sha') or 'n/a')[:12]}` · frameworks: {', '.join(es['frameworks'])} · mode: {report['audit']['analysis_mode']}", "",
              "| Critical | High | Medium | Low | Info |", "|---:|---:|---:|---:|---:|",
              f"| {es['critical']} | {es['high']} | {es['medium']} | {es['low']} | {es['info']} |", ""]
    lines += ["| Framework | Potentially non-compliant | Evidence of implementation | Needs human verification | Not assessable |", "|---|---:|---:|---:|---:|"]
    for fw in report["frameworks"]:
        lines.append(f"| {fw['name']} | {fw['controls_with_findings']} | {fw['coverage']['evidence_of_implementation']} | "
                     f"{fw['controls_requiring_human_verification']} | {fw['controls_not_assessable']} |")
    top = [f for f in report["findings"] if not f["suppressed"] and f["severity"] in ("critical", "high", "medium")][:max_items]
    if top:
        lines += ["", "### Top findings", "", "| Severity | Finding | Location | Controls |", "|---|---|---|---|"]
        for f in top:
            loc = f"`{f['file_path']}:{f['start_line']}`" if f["file_path"] else "repository"
            ctrls = ", ".join(sorted({f"{c['framework'].upper()} {c['ref']}" for c in f["controls"]})[:4])
            lines.append(f"| {f['severity']} | {f['title'].replace('|', '/')} | {loc} | {ctrls} |")
    lines += ["", f"<sub>{report['disclaimer']}</sub>", ""]
    return "\n".join(lines)
