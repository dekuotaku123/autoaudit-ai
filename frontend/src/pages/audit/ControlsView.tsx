import { Fragment, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { ChevronRight, Search } from "lucide-react";
import { api } from "@/lib/api";
import type { AuditDetail, ControlStatus } from "@/lib/types";
import { Badge, Card, EmptyState, ErrorState, Input, LoadingBlock, NativeSelect, Table, TBody, TD, TH, THead, TR } from "@/components/ui";
import { ControlStatusBadge } from "@/components/badges";
import { CONTROL_STATUS, FRAMEWORK_NAMES, cn } from "@/lib/utils";

export default function ControlsView({ audit }: { audit: AuditDetail }) {
  const [params, setParams] = useSearchParams();
  const framework = params.get("framework") ?? audit.frameworks[0];
  const status = params.get("status") ?? "";
  const [search, setSearch] = useState("");
  const [open, setOpen] = useState<string | null>(null);
  const q = useQuery({ queryKey: ["controls", audit.id, framework], queryFn: () => api.controls(audit.id, framework) });

  const rows = (q.data ?? []).filter(
    (c) => (!status || c.status === status) && (!search || `${c.ref} ${c.title} ${c.category}`.toLowerCase().includes(search.toLowerCase())),
  );
  const counts = (q.data ?? []).reduce<Record<string, number>>((m, c) => ((m[c.status] = (m[c.status] ?? 0) + 1), m), {});

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <NativeSelect value={framework} onChange={(e) => setParams({ framework: e.target.value }, { replace: true })} aria-label="Framework">
          {audit.frameworks.map((f) => (
            <option key={f} value={f}>
              {FRAMEWORK_NAMES[f] ?? f}
            </option>
          ))}
        </NativeSelect>
        <div className="flex flex-wrap gap-1">
          <button
            onClick={() => setParams({ framework }, { replace: true })}
            className={cn("rounded-md border px-2.5 py-1.5 text-xs font-medium", !status ? "border-primary bg-primary/10 text-primary" : "text-muted-foreground hover:bg-muted")}
          >
            All ({q.data?.length ?? 0})
          </button>
          {(Object.keys(CONTROL_STATUS) as ControlStatus[]).map((s) => (
            <button
              key={s}
              onClick={() => setParams({ framework, status: s }, { replace: true })}
              className={cn(
                "rounded-md border px-2.5 py-1.5 text-xs font-medium",
                status === s ? "border-primary bg-primary/10 text-primary" : "text-muted-foreground hover:bg-muted",
              )}
            >
              {CONTROL_STATUS[s].label} ({counts[s] ?? 0})
            </button>
          ))}
        </div>
        <div className="relative ml-auto w-full sm:w-64">
          <Search className="absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
          <Input className="pl-8" placeholder="Filter controls" value={search} onChange={(e) => setSearch(e.target.value)} aria-label="Filter controls" />
        </div>
      </div>
      <p className="text-xs text-muted-foreground">
        A control is never marked satisfied because no issue was found. “Evidence of implementation” means supporting artefacts were found in the repository; a human
        auditor must still verify the control.
      </p>

      <Card>
        {q.isLoading ? (
          <LoadingBlock className="p-5" rows={8} />
        ) : q.isError ? (
          <ErrorState className="m-5" error={q.error} onRetry={() => q.refetch()} />
        ) : rows.length === 0 ? (
          <EmptyState className="m-5" title="No controls match" />
        ) : (
          <Table>
            <THead>
              <TR>
                <TH className="w-8" />
                <TH className="w-28">Control</TH>
                <TH>Title</TH>
                <TH>Status</TH>
                <TH>Assessed by</TH>
                <TH className="text-right">Findings</TH>
              </TR>
            </THead>
            <TBody>
              {rows.map((c) => {
                const isOpen = open === c.control_id;
                return (
                  <Fragment key={c.control_id}>
                    <TR className="cursor-pointer" onClick={() => setOpen(isOpen ? null : c.control_id)} aria-expanded={isOpen}>
                      <TD>
                        <ChevronRight className={cn("h-4 w-4 text-muted-foreground transition-transform", isOpen && "rotate-90")} />
                      </TD>
                      <TD className="font-mono text-xs font-medium">{c.ref}</TD>
                      <TD>
                        <div className="font-medium">{c.title}</div>
                        <div className="text-xs text-muted-foreground">{c.category}</div>
                      </TD>
                      <TD>
                        <ControlStatusBadge status={c.status} />
                      </TD>
                      <TD className="text-xs">
                        {c.assessed_by}
                        {c.llm_validation ? <Badge className="ml-1">LLM-reviewed</Badge> : null}
                      </TD>
                      <TD className="text-right tabular-nums">{c.finding_ids.length || "—"}</TD>
                    </TR>
                    {isOpen && (
                      <TR className="hover:bg-transparent">
                        <TD />
                        <TD colSpan={5} className="space-y-3 pb-5 text-sm">
                          <div>
                            <div className="text-xs font-medium uppercase tracking-wide text-muted-foreground">Rationale</div>
                            <p className="mt-1">{c.rationale}</p>
                          </div>
                          <div className="grid gap-3 md:grid-cols-2">
                            <div>
                              <div className="text-xs font-medium uppercase tracking-wide text-muted-foreground">Assessability</div>
                              <p className="mt-1 text-muted-foreground">{c.assessability.replace(/_/g, " ")}</p>
                            </div>
                            {c.finding_ids.length > 0 && (
                              <div>
                                <div className="text-xs font-medium uppercase tracking-wide text-muted-foreground">Mapped findings</div>
                                <p className="mt-1">
                                  <Link to={`/audits/${audit.id}/findings?control_id=${encodeURIComponent(c.control_id)}`} className="text-primary hover:underline">
                                    {c.finding_ids.slice(0, 12).join(", ")}
                                    {c.finding_ids.length > 12 ? ` and ${c.finding_ids.length - 12} more` : ""}
                                  </Link>
                                </p>
                              </div>
                            )}
                          </div>
                          {c.evidence.length > 0 && (
                            <div>
                              <div className="text-xs font-medium uppercase tracking-wide text-muted-foreground">Positive evidence in repository</div>
                              <ul className="mt-1 space-y-1">
                                {c.evidence.map((e, i) => (
                                  <li key={i} className="text-xs">
                                    {String(e.title ?? e.rule_id ?? "evidence")}{" "}
                                    {e.file_path && (
                                      <span className="font-mono text-muted-foreground">
                                        {e.file_path}
                                        {e.start_line ? `:${e.start_line}` : ""}
                                      </span>
                                    )}
                                  </li>
                                ))}
                              </ul>
                            </div>
                          )}
                          {c.retrieved_context.length > 0 && (
                            <div>
                              <div className="text-xs font-medium uppercase tracking-wide text-muted-foreground">Retrieved repository context (RAG)</div>
                              <div className="mt-1 flex flex-wrap gap-1">
                                {c.retrieved_context.map((r, i) => (
                                  <Badge key={i} className="font-mono">
                                    {String(r.path)}
                                    {r.start_line ? `:${r.start_line}-${r.end_line}` : ""}
                                  </Badge>
                                ))}
                              </div>
                            </div>
                          )}
                          {c.llm_validation && (
                            <div>
                              <div className="text-xs font-medium uppercase tracking-wide text-muted-foreground">LLM review (advisory)</div>
                              <pre className="code-block mt-1 whitespace-pre-wrap">{JSON.stringify(c.llm_validation, null, 2)}</pre>
                            </div>
                          )}
                        </TD>
                      </TR>
                    )}
                  </Fragment>
                );
              })}
            </TBody>
          </Table>
        )}
      </Card>
    </div>
  );
}
