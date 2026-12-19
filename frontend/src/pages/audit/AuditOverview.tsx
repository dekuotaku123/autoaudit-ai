import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { AlertTriangle, CheckCircle2, Circle, CircleSlash, Loader2, RotateCcw, ShieldAlert, XCircle } from "lucide-react";
import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip as RTooltip } from "recharts";
import { api } from "@/lib/api";
import type { AuditDetail, Severity, Stage } from "@/lib/types";
import { Badge, Card, CardContent, CardDescription, CardHeader, CardTitle, ErrorState, Progress, Table, TBody, TD, TH, THead, TR } from "@/components/ui";
import { CONTROL_STATUS, FRAMEWORK_NAMES, SEVERITIES, SEVERITY_HEX, TERMINAL, cn, fmtDuration } from "@/lib/utils";

function StageIcon({ status }: { status: string }) {
  switch (status) {
    case "completed":
      return <CheckCircle2 className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />;
    case "running":
      return <Loader2 className="h-4 w-4 animate-spin text-primary" />;
    case "failed":
      return <XCircle className="h-4 w-4 text-destructive" />;
    case "skipped":
    case "cancelled":
      return <CircleSlash className="h-4 w-4 text-muted-foreground" />;
    case "retrying":
      return <RotateCcw className="h-4 w-4 text-amber-600" />;
    default:
      return <Circle className="h-4 w-4 text-muted-foreground/50" />;
  }
}

function detailText(d: Stage["detail"]): string {
  if (!d) return "";
  const parts: string[] = [];
  for (const [k, v] of Object.entries(d)) {
    if (v == null || typeof v === "object") continue;
    parts.push(`${k.replace(/_/g, " ")}: ${v}`);
    if (parts.length >= 4) break;
  }
  return parts.join(" · ");
}

export function StageList({ stages }: { stages: Stage[] }) {
  return (
    <ol className="space-y-0.5">
      {stages.map((s) => (
        <li key={s.name} className={cn("flex items-start gap-3 rounded-md px-2 py-2", s.status === "running" && "bg-primary/5")}>
          <div className="mt-0.5">
            <StageIcon status={s.status} />
          </div>
          <div className="min-w-0 flex-1">
            <div className="flex items-center justify-between gap-2">
              <span className={cn("text-sm", s.status === "pending" ? "text-muted-foreground" : "font-medium")}>{s.label}</span>
              <span className="shrink-0 text-xs tabular-nums text-muted-foreground">
                {s.attempts > 1 && <span className="mr-2 text-amber-600">attempt {s.attempts}</span>}
                {s.duration_ms != null ? fmtDuration(s.duration_ms) : s.status === "running" ? "running…" : ""}
              </span>
            </div>
            {s.error ? (
              <p className="mt-0.5 text-xs text-destructive">{s.error}</p>
            ) : (
              detailText(s.detail) && <p className="mt-0.5 truncate text-xs text-muted-foreground">{detailText(s.detail)}</p>
            )}
          </div>
        </li>
      ))}
    </ol>
  );
}

export default function AuditOverview({ audit }: { audit: AuditDetail }) {
  const active = !TERMINAL.has(audit.status);
  const progress = useQuery({
    queryKey: ["progress", audit.id],
    queryFn: () => api.progress(audit.id),
    refetchInterval: active ? 1500 : false,
    initialData: { id: audit.id, status: audit.status, progress: audit.progress, cancel_requested: audit.cancel_requested, stages: audit.stages },
  });
  const p = progress.data;
  const done = audit.status === "completed" || audit.status === "completed_with_errors";
  const sev = audit.summary?.by_severity ?? {};
  const pie = SEVERITIES.filter((s) => (sev[s] ?? 0) > 0).map((s) => ({ name: s, value: sev[s] as number }));
  const fws = (audit.summary?.frameworks ?? {}) as Record<string, Record<string, number>>;

  return (
    <div className="grid gap-4 lg:grid-cols-5">
      <Card className="lg:col-span-2">
        <CardHeader>
          <CardTitle>Pipeline</CardTitle>
          <CardDescription>
            {active ? "Stages run concurrently where dependencies allow. This view updates live." : `Finished with status “${audit.status.replace(/_/g, " ")}”.`}
          </CardDescription>
        </CardHeader>
        <CardContent>
          <div className="mb-4 flex items-center gap-3">
            <Progress value={p.progress} className="h-2.5" indicatorClassName={audit.status === "failed" ? "bg-destructive" : undefined} />
            <span className="w-10 text-right text-sm font-medium tabular-nums">{p.progress}%</span>
          </div>
          {progress.isError && <ErrorState error={progress.error} className="mb-3" />}
          <StageList stages={p.stages} />
          {audit.error && (
            <div className="mt-3 flex gap-2 rounded-md bg-destructive/10 p-3 text-sm text-destructive">
              <AlertTriangle className="h-4 w-4 shrink-0" /> {audit.error}
            </div>
          )}
        </CardContent>
      </Card>

      <div className="space-y-4 lg:col-span-3">
        {done ? (
          <>
            <Card>
              <CardHeader>
                <CardTitle>Findings summary</CardTitle>
                <CardDescription>
                  {audit.summary?.total_findings ?? 0} active findings
                  {audit.summary?.suppressed_or_rejected ? ` · ${audit.summary.suppressed_or_rejected} suppressed or rejected` : ""}
                  {audit.summary?.requires_human_review ? ` · ${audit.summary.requires_human_review} require human review` : ""}
                </CardDescription>
              </CardHeader>
              <CardContent className="flex flex-col items-center gap-6 sm:flex-row">
                <div className="h-44 w-44 shrink-0">
                  {pie.length ? (
                    <ResponsiveContainer>
                      <PieChart>
                        <Pie data={pie} dataKey="value" nameKey="name" innerRadius={48} outerRadius={78} paddingAngle={2} stroke="none" isAnimationActive={false}>
                          {pie.map((d) => (
                            <Cell key={d.name} fill={SEVERITY_HEX[d.name as Severity]} />
                          ))}
                        </Pie>
                        <RTooltip contentStyle={{ background: "hsl(var(--card))", border: "1px solid hsl(var(--border))", borderRadius: 8, fontSize: 12 }} />
                      </PieChart>
                    </ResponsiveContainer>
                  ) : (
                    <div className="flex h-full items-center justify-center text-sm text-muted-foreground">No findings</div>
                  )}
                </div>
                <div className="grid w-full grid-cols-5 gap-2">
                  {SEVERITIES.map((s) => (
                    <Link key={s} to={`/audits/${audit.id}/findings?severity=${s}`} className="rounded-md border p-3 text-center hover:bg-muted/40">
                      <div className="font-display text-[28px] leading-tight tabular-nums" style={{ color: SEVERITY_HEX[s] }}>
                        {sev[s] ?? 0}
                      </div>
                      <div className="text-xs capitalize text-muted-foreground">{s}</div>
                    </Link>
                  ))}
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardHeader>
                <CardTitle>Framework control assessment</CardTitle>
                <CardDescription>Evidence coverage is the share of controls with mapped findings or positive evidence — not a compliance score.</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                {Object.entries(fws).map(([fid, c]) => {
                  const total = c.total_controls || 1;
                  const parts: [keyof typeof CONTROL_STATUS, number][] = [
                    ["potentially_non_compliant", c.potentially_non_compliant ?? 0],
                    ["evidence_of_implementation", c.evidence_of_implementation ?? 0],
                    ["requires_human_verification", c.requires_human_verification ?? 0],
                    ["not_assessable", c.status_not_assessable ?? 0],
                  ];
                  return (
                    <Link key={fid} to={`/audits/${audit.id}/controls?framework=${fid}`} className="block rounded-md p-1 hover:bg-muted/30">
                      <div className="mb-1.5 flex items-baseline justify-between text-sm">
                        <span className="font-medium">{FRAMEWORK_NAMES[fid] ?? fid}</span>
                        <span className="text-xs text-muted-foreground">
                          {c.total_controls} controls · {c.evidence_coverage_pct}% with repository evidence
                        </span>
                      </div>
                      <div className="flex h-2.5 overflow-hidden rounded-full bg-muted">
                        {parts.map(([k, n]) => (n ? <div key={k} title={`${CONTROL_STATUS[k].label}: ${n}`} style={{ width: `${(100 * n) / total}%`, background: CONTROL_STATUS[k].hex }} /> : null))}
                      </div>
                      <div className="mt-1.5 flex flex-wrap gap-x-4 text-xs text-muted-foreground">
                        {parts.map(([k, n]) => (
                          <span key={k}>
                            {CONTROL_STATUS[k].label}: <span className="font-medium text-foreground">{n}</span>
                          </span>
                        ))}
                      </div>
                    </Link>
                  );
                })}
              </CardContent>
            </Card>
          </>
        ) : (
          <Card>
            <CardContent className="flex flex-col items-center gap-2 p-10 text-center text-sm text-muted-foreground">
              {active ? (
                <>
                  <Loader2 className="h-6 w-6 animate-spin text-primary" />
                  Results appear here when the audit completes.
                </>
              ) : (
                <>No results: the audit {audit.status === "cancelled" ? "was cancelled" : "failed"} before a report was produced.</>
              )}
            </CardContent>
          </Card>
        )}

        {audit.scanners.length > 0 && (
          <Card>
            <CardHeader>
              <CardTitle>Analysis engines</CardTitle>
              <CardDescription>Exact tool versions and outcomes for this run.</CardDescription>
            </CardHeader>
            <CardContent className="p-0">
              <Table>
                <THead>
                  <TR>
                    <TH>Engine</TH>
                    <TH>Version</TH>
                    <TH>Status</TH>
                    <TH className="text-right">Raw issues</TH>
                    <TH className="text-right">Duration</TH>
                  </TR>
                </THead>
                <TBody>
                  {audit.scanners.map((s) => (
                    <TR key={s.scanner}>
                      <TD className="font-medium">{s.scanner}</TD>
                      <TD className="font-mono text-xs">{s.version ?? "—"}</TD>
                      <TD>
                        <Badge
                          className={
                            s.status === "completed"
                              ? "bg-emerald-100 text-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-300"
                              : s.status === "failed"
                                ? "bg-red-100 text-red-800 dark:bg-red-950/60 dark:text-red-300"
                                : ""
                          }
                        >
                          {s.status}
                        </Badge>
                        {s.error && <div className="mt-1 max-w-xs truncate text-xs text-muted-foreground" title={s.error}>{s.error}</div>}
                      </TD>
                      <TD className="text-right tabular-nums">{s.issue_count}</TD>
                      <TD className="text-right text-xs tabular-nums">{fmtDuration(s.duration_ms)}</TD>
                    </TR>
                  ))}
                </TBody>
              </Table>
            </CardContent>
          </Card>
        )}

        {done && (audit.summary?.security_events as number) > 0 && (
          <div className="flex gap-3 rounded-lg border border-amber-500/40 bg-amber-50 p-4 text-sm dark:bg-amber-950/30">
            <ShieldAlert className="h-5 w-5 shrink-0 text-amber-600" />
            <div>
              <p className="font-medium">Possible prompt-injection content detected</p>
              <p className="text-muted-foreground">
                {String(audit.summary?.security_events)} location(s) contain text that resembles instructions to an AI system. This content was treated as data and never
                followed. See the report for locations.
              </p>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
