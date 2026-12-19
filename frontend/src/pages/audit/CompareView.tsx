import { useSearchParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { ArrowDownRight, ArrowRight, ArrowUpRight, GitCompare, Minus } from "lucide-react";
import { api, ApiError } from "@/lib/api";
import type { AuditDetail, Comparison } from "@/lib/types";
import { Card, CardContent, CardDescription, CardHeader, CardTitle, EmptyState, ErrorState, LoadingBlock, NativeSelect, Table, TBody, TD, TH, THead, TR } from "@/components/ui";
import { ControlStatusBadge, SeverityBadge } from "@/components/badges";
import { FRAMEWORK_NAMES, SEVERITIES, fmtDate, shortSha } from "@/lib/utils";
import type { ControlStatus } from "@/lib/types";

function FindingList({ items, empty }: { items: Comparison["new_findings"]; empty: string }) {
  if (!items.length) return <p className="px-5 pb-5 text-sm text-muted-foreground">{empty}</p>;
  return (
    <Table>
      <TBody>
        {items.map((f) => (
          <TR key={`${f.id}-${f.rule_id}-${f.file_path}-${f.start_line}`}>
            <TD className="w-24">
              <SeverityBadge severity={f.severity} />
            </TD>
            <TD>
              <div className="font-medium">{f.title}</div>
              <div className="font-mono text-xs text-muted-foreground">
                {f.rule_id} · {f.file_path}
                {f.start_line ? `:${f.start_line}` : ""}
              </div>
            </TD>
          </TR>
        ))}
      </TBody>
    </Table>
  );
}

export default function CompareView({ audit }: { audit: AuditDetail }) {
  const [params, setParams] = useSearchParams();
  const base = params.get("base") ?? undefined;
  const history = useQuery({ queryKey: ["audits", { repository_id: audit.repository_id }], queryFn: () => api.audits({ repository_id: audit.repository_id }) });
  const candidates = (history.data?.items ?? []).filter(
    (a) => a.id !== audit.id && (a.status === "completed" || a.status === "completed_with_errors") && new Date(a.created_at) < new Date(audit.created_at),
  );
  const q = useQuery({ queryKey: ["compare", audit.id, base], queryFn: () => api.compare(audit.id, base), retry: false });

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <span className="text-muted-foreground">Compare this audit with</span>
        <NativeSelect value={base ?? ""} onChange={(e) => setParams(e.target.value ? { base: e.target.value } : {}, { replace: true })} aria-label="Base audit">
          <option value="">the previous completed audit</option>
          {candidates.map((a) => (
            <option key={a.id} value={a.id}>
              {fmtDate(a.created_at)} · {shortSha(a.commit_sha)}
            </option>
          ))}
        </NativeSelect>
      </div>

      {q.isLoading ? (
        <LoadingBlock rows={6} />
      ) : q.isError ? (
        q.error instanceof ApiError && q.error.status === 404 ? (
          <EmptyState icon={GitCompare} title="Nothing to compare yet" description="Run another audit of this repository (for example after fixing issues) to see what changed." />
        ) : (
          <ErrorState error={q.error} onRetry={() => q.refetch()} />
        )
      ) : (
        (() => {
          const c = q.data!;
          return (
            <>
              <Card>
                <CardHeader>
                  <CardTitle>
                    {shortSha(c.base.commit_sha)} <ArrowRight className="inline h-4 w-4" /> {shortSha(c.head.commit_sha)}
                  </CardTitle>
                  <CardDescription>
                    Base report {fmtDate(c.base.generated_at)} → this report {fmtDate(c.head.generated_at)}. Findings are matched by fingerprint.
                  </CardDescription>
                </CardHeader>
                <CardContent className="grid grid-cols-2 gap-3 sm:grid-cols-4 lg:grid-cols-8">
                  <div className="rounded-md border p-3">
                    <div className="font-display text-[28px] leading-tight tabular-nums text-red-600">{c.new_findings.length}</div>
                    <div className="text-xs text-muted-foreground">new</div>
                  </div>
                  <div className="rounded-md border p-3">
                    <div className="font-display text-[28px] leading-tight tabular-nums text-emerald-600">{c.resolved_findings.length}</div>
                    <div className="text-xs text-muted-foreground">resolved</div>
                  </div>
                  <div className="rounded-md border p-3">
                    <div className="font-display text-[28px] leading-tight tabular-nums">{c.persisting_count}</div>
                    <div className="text-xs text-muted-foreground">persisting</div>
                  </div>
                  {SEVERITIES.map((s) => {
                    const d = c.severity_delta[s] ?? 0;
                    return (
                      <div key={s} className="rounded-md border p-3">
                        <div className={`flex items-center gap-1 text-xl font-semibold tabular-nums ${d > 0 ? "text-red-600" : d < 0 ? "text-emerald-600" : ""}`}>
                          {d > 0 ? <ArrowUpRight className="h-4 w-4" /> : d < 0 ? <ArrowDownRight className="h-4 w-4" /> : <Minus className="h-4 w-4 text-muted-foreground" />}
                          {d > 0 ? `+${d}` : d}
                        </div>
                        <div className="text-xs capitalize text-muted-foreground">{s}</div>
                      </div>
                    );
                  })}
                </CardContent>
              </Card>
              <div className="grid gap-4 lg:grid-cols-2">
                <Card>
                  <CardHeader>
                    <CardTitle>New findings</CardTitle>
                  </CardHeader>
                  <CardContent className="p-0">
                    <FindingList items={c.new_findings} empty="No new findings." />
                  </CardContent>
                </Card>
                <Card>
                  <CardHeader>
                    <CardTitle>Resolved findings</CardTitle>
                    <CardDescription>No longer detected. Confirm the fix rather than a scanner or scope change.</CardDescription>
                  </CardHeader>
                  <CardContent className="p-0">
                    <FindingList items={c.resolved_findings} empty="No findings resolved." />
                  </CardContent>
                </Card>
              </div>
              <Card>
                <CardHeader>
                  <CardTitle>Control status changes</CardTitle>
                </CardHeader>
                <CardContent className="p-0">
                  {c.control_status_changes.length === 0 ? (
                    <p className="px-5 pb-5 text-sm text-muted-foreground">No control changed status.</p>
                  ) : (
                    <Table>
                      <THead>
                        <TR>
                          <TH>Control</TH>
                          <TH>Before</TH>
                          <TH>After</TH>
                        </TR>
                      </THead>
                      <TBody>
                        {c.control_status_changes.map((x) => (
                          <TR key={x.control_id}>
                            <TD className="font-mono text-xs">
                              {FRAMEWORK_NAMES[x.framework] ?? x.framework} {x.ref}
                            </TD>
                            <TD>
                              <ControlStatusBadge status={x.from as ControlStatus} />
                            </TD>
                            <TD>
                              <ControlStatusBadge status={x.to as ControlStatus} />
                            </TD>
                          </TR>
                        ))}
                      </TBody>
                    </Table>
                  )}
                </CardContent>
              </Card>
            </>
          );
        })()
      )}
    </div>
  );
}
