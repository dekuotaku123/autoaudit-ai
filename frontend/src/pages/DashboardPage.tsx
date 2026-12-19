import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { Activity, AlertOctagon, AlertTriangle, FolderGit2, Info, ListChecks, Plus } from "lucide-react";
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip as RTooltip, XAxis, YAxis } from "recharts";
import { api } from "@/lib/api";
import { PageHeader } from "@/components/Layout";
import { Card, CardContent, CardDescription, CardHeader, CardTitle, EmptyState, ErrorState, Skeleton, Tooltip, buttonVariants } from "@/components/ui";
import { SeverityBadge, StatusBadge } from "@/components/badges";
import { CONTROL_STATUS, FRAMEWORK_NAMES, SEVERITIES, SEVERITY_HEX, cn, fmtRelative } from "@/lib/utils";
import type { ControlStatus } from "@/lib/types";
import { SeverityBar } from "@/components/charts";

function Stat({ label, value, icon: Icon, tone, to }: { label: string; value: number | string; icon: React.ComponentType<{ className?: string }>; tone?: string; to?: string }) {
  const body = (
    <Card className={cn("transition-all", to && "hover:-translate-y-0.5 hover:border-primary hover:shadow-brutal")}>
      <CardContent className="flex items-center gap-4 p-5">
        <div className={cn("flex h-11 w-11 items-center justify-center rounded-md border-2 border-ink bg-muted", tone)}>
          <Icon className="h-5 w-5" />
        </div>
        <div>
          <div className="font-display text-[28px] leading-tight tabular-nums">{value}</div>
          <div className="text-xs text-muted-foreground">{label}</div>
        </div>
      </CardContent>
    </Card>
  );
  return to ? <Link to={to}>{body}</Link> : body;
}

export default function DashboardPage() {
  const q = useQuery({ queryKey: ["dashboard"], queryFn: api.dashboard, refetchInterval: (query) => (query.state.data?.active_audits ? 4000 : false) });

  if (q.isError) return <ErrorState error={q.error} onRetry={() => q.refetch()} />;
  const d = q.data;

  return (
    <>
      <PageHeader
        title="Dashboard"
        description="Current posture from the latest completed audit of each repository."
        actions={
          <Link to="/repositories?add=1" className={buttonVariants()}>
            <Plus /> Add repository
          </Link>
        }
      />
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {!d ? (
          Array.from({ length: 4 }).map((_, i) => <Skeleton key={i} className="h-[82px]" />)
        ) : (
          <>
            <Stat label="Repositories" value={d.repositories} icon={FolderGit2} to="/repositories" tone="!bg-lime text-ink" />
            <Stat label={`Audits (${d.active_audits} active)`} value={d.audits} icon={d.active_audits ? Activity : ListChecks} to="/audits" tone="!bg-cyan text-ink" />
            <Stat label="Open critical findings" value={d.critical_findings} icon={AlertOctagon} tone="!bg-pink text-white" />
            <Stat label="Open high findings" value={d.high_findings} icon={AlertTriangle} tone="!bg-[#ffb000] text-ink" />
          </>
        )}
      </div>

      {d && d.audits === 0 ? (
        <EmptyState
          className="mt-6"
          icon={FolderGit2}
          title="No audits yet"
          description="Upload a repository ZIP or connect a Git repository, then start an audit against SOC 2, HIPAA or ISO 27001."
          action={
            <Link to="/repositories?add=1" className={buttonVariants()}>
              <Plus /> Add your first repository
            </Link>
          }
        />
      ) : (
        <div className="mt-6 grid gap-4 lg:grid-cols-5">
          <Card className="lg:col-span-3">
            <CardHeader>
              <CardTitle>Findings by severity — recent audits</CardTitle>
              <CardDescription>Active (non-suppressed) findings per completed audit, oldest to newest.</CardDescription>
            </CardHeader>
            <CardContent className="h-72">
              {!d ? (
                <Skeleton className="h-full" />
              ) : d.trend.length === 0 ? (
                <EmptyState title="No completed audits yet" className="h-full py-6" />
              ) : (
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={d.trend.map((t, i) => ({ name: `#${i + 1} ${t.repository_name}`, ...t.by_severity }))} margin={{ left: -18, right: 8 }}>
                    <CartesianGrid vertical={false} />
                    <XAxis dataKey="name" tick={{ fontSize: 11 }} interval={0} tickFormatter={(v: string) => (v.length > 14 ? v.slice(0, 13) + "…" : v)} />
                    <YAxis allowDecimals={false} tick={{ fontSize: 11 }} />
                    <RTooltip
                      cursor={{ fill: "hsl(var(--muted))" }}
                      contentStyle={{ background: "hsl(var(--card))", border: "1px solid hsl(var(--border))", borderRadius: 8, fontSize: 12 }}
                    />
                    <Legend wrapperStyle={{ fontSize: 12 }} />
                    {SEVERITIES.map((s) => (
                      <Bar key={s} dataKey={s} stackId="a" fill={SEVERITY_HEX[s]} name={s[0].toUpperCase() + s.slice(1)} maxBarSize={44} />
                    ))}
                  </BarChart>
                </ResponsiveContainer>
              )}
            </CardContent>
          </Card>

          <Card className="lg:col-span-2">
            <CardHeader>
              <CardTitle className="flex items-center gap-1.5">
                Framework evidence coverage
                <Tooltip content={d?.coverage_definition ?? ""}>
                  <Info className="h-3.5 w-3.5 cursor-help text-muted-foreground" />
                </Tooltip>
              </CardTitle>
              <CardDescription>Control assessment outcomes. Not a compliance percentage.</CardDescription>
            </CardHeader>
            <CardContent className="space-y-5">
              {!d ? (
                <Skeleton className="h-40" />
              ) : d.framework_coverage.length === 0 ? (
                <p className="text-sm text-muted-foreground">No completed audits yet.</p>
              ) : (
                d.framework_coverage.map((f) => {
                  const total = f.control_assessments || 1;
                  return (
                    <div key={f.framework}>
                      <div className="mb-1.5 flex items-baseline justify-between text-sm">
                        <Link to={`/frameworks/${f.framework}`} className="font-medium hover:underline">
                          {f.name}
                        </Link>
                        <span className="text-xs text-muted-foreground">{f.evidence_coverage_pct}% with repository evidence</span>
                      </div>
                      <div className="flex h-2.5 overflow-hidden rounded-full bg-muted">
                        {(Object.keys(CONTROL_STATUS) as ControlStatus[]).map((s) =>
                          f.statuses[s] ? (
                            <Tooltip key={s} content={`${CONTROL_STATUS[s].label}: ${f.statuses[s]}`}>
                              <div style={{ width: `${(100 * (f.statuses[s] ?? 0)) / total}%`, background: CONTROL_STATUS[s].hex }} />
                            </Tooltip>
                          ) : null,
                        )}
                      </div>
                    </div>
                  );
                })
              )}
              {d && d.framework_coverage.length > 0 && (
                <div className="flex flex-wrap gap-x-3 gap-y-1 pt-1 text-[11px] text-muted-foreground">
                  {(Object.keys(CONTROL_STATUS) as ControlStatus[]).map((s) => (
                    <span key={s} className="flex items-center gap-1">
                      <span className="h-2 w-2 rounded-full" style={{ background: CONTROL_STATUS[s].hex }} />
                      {CONTROL_STATUS[s].label}
                    </span>
                  ))}
                </div>
              )}
            </CardContent>
          </Card>

          <Card className="lg:col-span-5">
            <CardHeader className="flex-row items-center justify-between">
              <div>
                <CardTitle>Recent audits</CardTitle>
                <CardDescription>Latest eight audits across your organization.</CardDescription>
              </div>
              <Link to="/audits" className={buttonVariants({ variant: "ghost", size: "sm" })}>
                View all
              </Link>
            </CardHeader>
            <CardContent className="p-0">
              {!d ? (
                <div className="p-5">
                  <Skeleton className="h-32" />
                </div>
              ) : (
                <ul className="divide-y">
                  {d.recent_audits.map((a) => (
                    <li key={a.id}>
                      <Link to={`/audits/${a.id}`} className="flex flex-wrap items-center gap-x-4 gap-y-2 px-5 py-3 hover:bg-muted/40">
                        <div className="min-w-0 flex-1">
                          <div className="truncate text-sm font-medium">{a.repository_name}</div>
                          <div className="text-xs text-muted-foreground">
                            {a.frameworks.map((f) => FRAMEWORK_NAMES[f] ?? f).join(" · ")} · {fmtRelative(a.created_at)}
                          </div>
                        </div>
                        {a.summary?.by_severity ? (
                          <SeverityBar counts={a.summary.by_severity} className="w-40" />
                        ) : (
                          <span className="w-40 text-xs text-muted-foreground">{a.status === "running" ? `${a.progress}%` : ""}</span>
                        )}
                        {a.summary?.by_severity?.critical ? <SeverityBadge severity="critical" className="tabular-nums" /> : null}
                        <StatusBadge status={a.status} />
                      </Link>
                    </li>
                  ))}
                </ul>
              )}
            </CardContent>
          </Card>
        </div>
      )}
    </>
  );
}
