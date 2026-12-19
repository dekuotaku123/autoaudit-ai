import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, Download, FileJson, FileText, Info } from "lucide-react";
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip as RTooltip, XAxis, YAxis } from "recharts";
import { api, exportUrl } from "@/lib/api";
import type { AuditDetail, PlanItem } from "@/lib/types";
import { Card, CardContent, CardDescription, CardHeader, CardTitle, ErrorState, LoadingBlock, Table, TBody, TD, TH, THead, TR, buttonVariants } from "@/components/ui";
import { SeverityBadge } from "@/components/badges";
import { CONTROL_STATUS, SEVERITIES, SEVERITY_HEX, TRIAGE, fmtDate, shortSha } from "@/lib/utils";

const TIER_LABEL: Record<string, string> = { fix_now: "Fix now", plan: "Plan", backlog: "Backlog" };

function PlanTable({ items, auditId }: { items: PlanItem[]; auditId: string }) {
  return (
    <Table>
      <THead>
        <TR>
          <TH className="w-20">ID</TH>
          <TH className="w-24">Severity</TH>
          <TH>Finding</TH>
          <TH>Remediation</TH>
          <TH className="text-right">Priority</TH>
        </TR>
      </THead>
      <TBody>
        {items.map((p) => (
          <TR key={p.id}>
            <TD className="font-mono text-xs">
              <Link className="text-primary hover:underline" to={`/audits/${auditId}/findings?q=${p.id}`}>
                {p.id}
              </Link>
            </TD>
            <TD>
              <SeverityBadge severity={p.severity} />
            </TD>
            <TD className="max-w-xs">
              <div className="font-medium">{p.title}</div>
              <div className="font-mono text-xs text-muted-foreground">
                {p.file_path}
                {p.start_line ? `:${p.start_line}` : ""}
              </div>
            </TD>
            <TD className="max-w-md text-xs text-muted-foreground">{p.remediation}</TD>
            <TD className="text-right font-mono text-xs tabular-nums">{p.priority_score}</TD>
          </TR>
        ))}
      </TBody>
    </Table>
  );
}

export default function ReportView({ audit }: { audit: AuditDetail }) {
  const q = useQuery({ queryKey: ["report", audit.id], queryFn: () => api.report(audit.id) });
  if (q.isLoading) return <LoadingBlock rows={8} />;
  if (q.isError) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  const r = q.data!;
  const es = r.executive_summary;
  const fwChart = r.frameworks.map((f) => ({
    name: f.name,
    potentially_non_compliant: f.coverage.potentially_non_compliant,
    evidence_of_implementation: f.coverage.evidence_of_implementation,
    requires_human_verification: f.coverage.requires_human_verification,
    not_assessable: f.coverage.status_not_assessable,
  }));

  return (
    <div className="space-y-4">
      <div className="flex gap-3 rounded-lg border border-amber-500/40 bg-amber-50 p-4 text-sm dark:bg-amber-950/30">
        <AlertTriangle className="h-5 w-5 shrink-0 text-amber-600" />
        <p className="text-amber-900 dark:text-amber-200">{r.disclaimer}</p>
      </div>

      <Card>
        <CardHeader className="flex-row items-start justify-between gap-4">
          <div>
            <CardTitle className="text-base">Executive summary</CardTitle>
            <CardDescription>
              Generated {fmtDate(r.generated_at)} by {r.tool.name} {r.tool.version} · report schema {r.schema_version}
            </CardDescription>
          </div>
          <div className="flex gap-2">
            <a href={exportUrl(audit.id, "pdf")} download className={buttonVariants({ variant: "outline", size: "sm" })}>
              <FileText /> PDF
            </a>
            <a href={exportUrl(audit.id, "json")} download className={buttonVariants({ variant: "outline", size: "sm" })}>
              <FileJson /> JSON
            </a>
            <a href={exportUrl(audit.id, "html")} target="_blank" rel="noopener noreferrer" className={buttonVariants({ variant: "outline", size: "sm" })}>
              <Download /> HTML
            </a>
          </div>
        </CardHeader>
        <CardContent>
          <dl className="grid gap-4 text-sm sm:grid-cols-2 lg:grid-cols-4">
            <div>
              <dt className="text-xs text-muted-foreground">Repository</dt>
              <dd className="font-medium">{es.repository}</dd>
            </div>
            <div>
              <dt className="text-xs text-muted-foreground">Commit / branch</dt>
              <dd className="font-mono text-xs">
                {shortSha(es.commit_sha)} {es.branch ? `(${es.branch})` : ""}
              </dd>
            </div>
            <div>
              <dt className="text-xs text-muted-foreground">Frameworks</dt>
              <dd>{es.frameworks.join(", ")}</dd>
            </div>
            <div>
              <dt className="text-xs text-muted-foreground">Analysis</dt>
              <dd>
                {r.audit.analysis_mode}
                {r.audit.llm?.mode && r.audit.llm.mode !== "deterministic" ? ` · ${r.audit.llm.verified ?? 0} LLM findings verified, ${r.audit.llm.rejected ?? 0} rejected` : ""}
              </dd>
            </div>
          </dl>
          <div className="mt-5 grid grid-cols-2 gap-2 sm:grid-cols-6">
            <div className="rounded-md border p-3">
              <div className="font-display text-[28px] leading-tight tabular-nums">{es.total_findings}</div>
              <div className="text-xs text-muted-foreground">active findings</div>
            </div>
            {SEVERITIES.map((s) => (
              <div key={s} className="rounded-md border p-3">
                <div className="font-display text-[28px] leading-tight tabular-nums" style={{ color: SEVERITY_HEX[s] }}>
                  {es.by_severity[s] ?? 0}
                </div>
                <div className="text-xs capitalize text-muted-foreground">{s}</div>
              </div>
            ))}
          </div>
          {r.triage_summary && Object.keys(r.triage_summary).length > 0 && (
            <p className="mt-3 text-xs text-muted-foreground">
              Triage progress: {Object.entries(r.triage_summary).map(([k, v]) => `${TRIAGE[k] ?? k} ${v}`).join(" · ")}
            </p>
          )}
        </CardContent>
      </Card>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Framework breakdown</CardTitle>
            <CardDescription>Number of controls per assessment status.</CardDescription>
          </CardHeader>
          <CardContent className="h-64">
            <ResponsiveContainer>
              <BarChart data={fwChart} layout="vertical" margin={{ left: 10, right: 10 }}>
                <CartesianGrid horizontal={false} />
                <XAxis type="number" allowDecimals={false} tick={{ fontSize: 11 }} />
                <YAxis type="category" dataKey="name" width={72} tick={{ fontSize: 12 }} />
                <RTooltip cursor={{ fill: "hsl(var(--muted))" }} contentStyle={{ background: "hsl(var(--card))", border: "1px solid hsl(var(--border))", borderRadius: 8, fontSize: 12 }} />
                <Legend wrapperStyle={{ fontSize: 11 }} />
                {(Object.keys(CONTROL_STATUS) as (keyof typeof CONTROL_STATUS)[]).map((k) => (
                  <Bar key={k} dataKey={k} stackId="s" name={CONTROL_STATUS[k].label} fill={CONTROL_STATUS[k].hex} maxBarSize={28} />
                ))}
              </BarChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-1.5">
              Coverage metrics <Info className="h-3.5 w-3.5 text-muted-foreground" />
            </CardTitle>
            <CardDescription>{r.frameworks[0]?.coverage.definitions.evidence_coverage_pct}</CardDescription>
          </CardHeader>
          <CardContent>
            <Table>
              <THead>
                <TR>
                  <TH>Framework</TH>
                  <TH className="text-right">Controls</TH>
                  <TH className="text-right">Automatable</TH>
                  <TH className="text-right">Evidence coverage</TH>
                </TR>
              </THead>
              <TBody>
                {r.frameworks.map((f) => (
                  <TR key={f.id}>
                    <TD>
                      <div className="font-medium">{f.name}</div>
                      <div className="text-xs text-muted-foreground">{f.version}</div>
                    </TD>
                    <TD className="text-right tabular-nums">{f.coverage.total_controls}</TD>
                    <TD className="text-right tabular-nums">{f.coverage.automated_coverage_pct}%</TD>
                    <TD className="text-right tabular-nums">{f.coverage.evidence_coverage_pct}%</TD>
                  </TR>
                ))}
              </TBody>
            </Table>
            <p className="mt-3 text-xs text-muted-foreground">Automatable: {r.frameworks[0]?.coverage.definitions.automated_coverage_pct}</p>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>Remediation plan</CardTitle>
          <CardDescription>{r.remediation_plan.model.description}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-6 p-0 pb-5">
          {Object.entries(r.remediation_plan.tiers).map(([tier, items]) =>
            items.length ? (
              <div key={tier}>
                <div className="flex items-baseline gap-2 px-5 pb-2">
                  <h4 className="text-sm font-semibold">{TIER_LABEL[tier] ?? tier}</h4>
                  <span className="text-xs text-muted-foreground">
                    {items.length} item{items.length === 1 ? "" : "s"} — {r.remediation_plan.model.tiers[tier]}
                  </span>
                </div>
                <PlanTable items={items} auditId={audit.id} />
              </div>
            ) : null,
          )}
        </CardContent>
      </Card>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Assessment limitations</CardTitle>
          </CardHeader>
          <CardContent>
            <ul className="list-disc space-y-1.5 pl-5 text-sm text-muted-foreground">
              {es.assessment_limitations.map((l, i) => (
                <li key={i}>{l}</li>
              ))}
            </ul>
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>Framework sources & attribution</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3 text-sm">
            {r.frameworks.map((f) => (
              <div key={f.id}>
                <div className="font-medium">{f.full_name}</div>
                <p className="text-xs text-muted-foreground">{f.attribution}</p>
                <p className="mt-0.5 text-xs text-muted-foreground">{f.disclaimer}</p>
              </div>
            ))}
          </CardContent>
        </Card>
      </div>

      {r.security_events.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle>Security events during analysis</CardTitle>
            <CardDescription>Repository content that attempted to address an AI system. It was treated as data only.</CardDescription>
          </CardHeader>
          <CardContent>
            <ul className="space-y-1 text-sm">
              {r.security_events.map((e, i) => (
                <li key={i}>
                  <span className="font-medium">{e.type.replace(/_/g, " ")}</span>{" "}
                  <span className="font-mono text-xs text-muted-foreground">
                    {e.file_path}
                    {e.start_line ? `:${e.start_line}-${e.end_line}` : ""}
                  </span>
                </li>
              ))}
            </ul>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
