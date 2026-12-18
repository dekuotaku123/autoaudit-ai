import { useEffect, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { FileSearch, Search, X } from "lucide-react";
import { api, type FindingFilters } from "@/lib/api";
import type { AuditDetail } from "@/lib/types";
import { Button, Card, EmptyState, ErrorState, Input, LoadingBlock, NativeSelect, Table, TBody, TD, TH, THead, TR } from "@/components/ui";
import { HumanReviewBadge, OriginBadge, SeverityBadge, TriageBadge } from "@/components/badges";
import { FRAMEWORK_NAMES, SEVERITIES, TRIAGE, cn } from "@/lib/utils";

const PAGE_SIZE = 50;

export default function FindingsExplorer({ audit }: { audit: AuditDetail }) {
  const navigate = useNavigate();
  const [params, setParams] = useSearchParams();
  const [search, setSearch] = useState(params.get("q") ?? "");

  const filters: FindingFilters = {
    page: Number(params.get("page") ?? 1),
    page_size: PAGE_SIZE,
    severity: params.getAll("severity"),
    framework: params.get("framework") ?? undefined,
    control_id: params.get("control_id") ?? undefined,
    triage_status: params.get("triage_status") ?? undefined,
    origin: params.get("origin") ?? undefined,
    q: params.get("q") ?? undefined,
    include_suppressed: params.get("include_suppressed") === "true",
    sort: (params.get("sort") as FindingFilters["sort"]) ?? "severity",
  };

  const update = (patch: Record<string, string | string[] | undefined>) => {
    const next = new URLSearchParams(params);
    for (const [k, v] of Object.entries(patch)) {
      next.delete(k);
      if (Array.isArray(v)) v.forEach((x) => next.append(k, x));
      else if (v) next.set(k, v);
    }
    if (!("page" in patch)) next.delete("page");
    setParams(next, { replace: true });
  };

  useEffect(() => {
    const t = setTimeout(() => {
      if ((params.get("q") ?? "") !== search) update({ q: search || undefined });
    }, 300);
    return () => clearTimeout(t);
  }, [search]); // eslint-disable-line react-hooks/exhaustive-deps

  const q = useQuery({ queryKey: ["findings", audit.id, filters], queryFn: () => api.findings(audit.id, filters), placeholderData: keepPreviousData });
  const pages = q.data ? Math.max(1, Math.ceil(q.data.total / PAGE_SIZE)) : 1;
  const anyFilter = filters.severity!.length || filters.framework || filters.control_id || filters.triage_status || filters.origin || filters.q || filters.include_suppressed;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative w-full sm:w-72">
          <Search className="absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
          <Input className="pl-8" placeholder="Search title, file, rule, F-ID…" value={search} onChange={(e) => setSearch(e.target.value)} aria-label="Search findings" />
        </div>
        <div className="flex flex-wrap gap-1" role="group" aria-label="Severity filter">
          {SEVERITIES.map((s) => {
            const on = filters.severity!.includes(s);
            return (
              <button
                key={s}
                onClick={() => update({ severity: on ? filters.severity!.filter((x) => x !== s) : [...filters.severity!, s] })}
                className={cn(
                  "rounded-md border px-2.5 py-1.5 text-xs font-medium capitalize transition-colors",
                  on ? "border-primary bg-primary/10 text-primary" : "text-muted-foreground hover:bg-muted",
                )}
                aria-pressed={on}
              >
                {s}
              </button>
            );
          })}
        </div>
        <NativeSelect value={filters.framework ?? ""} onChange={(e) => update({ framework: e.target.value || undefined, control_id: undefined })} aria-label="Framework">
          <option value="">All frameworks</option>
          {audit.frameworks.map((f) => (
            <option key={f} value={f}>
              {FRAMEWORK_NAMES[f] ?? f}
            </option>
          ))}
        </NativeSelect>
        <NativeSelect value={filters.triage_status ?? ""} onChange={(e) => update({ triage_status: e.target.value || undefined })} aria-label="Triage status">
          <option value="">Any triage status</option>
          {Object.entries(TRIAGE).map(([k, v]) => (
            <option key={k} value={k}>
              {v}
            </option>
          ))}
        </NativeSelect>
        <NativeSelect value={filters.origin ?? ""} onChange={(e) => update({ origin: e.target.value || undefined })} aria-label="Origin">
          <option value="">All origins</option>
          <option value="deterministic">Deterministic scanners</option>
          <option value="llm">LLM-assisted</option>
        </NativeSelect>
        <NativeSelect value={filters.sort} onChange={(e) => update({ sort: e.target.value })} aria-label="Sort">
          <option value="severity">Sort: severity</option>
          <option value="priority">Sort: remediation priority</option>
          <option value="file">Sort: file</option>
        </NativeSelect>
        <label className="flex items-center gap-1.5 text-xs text-muted-foreground">
          <input type="checkbox" checked={filters.include_suppressed} onChange={(e) => update({ include_suppressed: e.target.checked ? "true" : undefined })} />
          Show suppressed
        </label>
        {anyFilter ? (
          <Button
            variant="ghost"
            size="sm"
            onClick={() => {
              setSearch("");
              setParams({}, { replace: true });
            }}
          >
            <X /> Clear
          </Button>
        ) : null}
      </div>
      {filters.control_id && (
        <p className="text-sm text-muted-foreground">
          Showing findings mapped to control <span className="font-mono font-medium text-foreground">{filters.control_id}</span>
        </p>
      )}

      <Card>
        {q.isLoading ? (
          <LoadingBlock className="p-5" rows={8} />
        ) : q.isError ? (
          <ErrorState className="m-5" error={q.error} onRetry={() => q.refetch()} />
        ) : q.data!.items.length === 0 ? (
          <EmptyState
            className="m-5"
            icon={FileSearch}
            title={anyFilter ? "No findings match these filters" : "No findings"}
            description={anyFilter ? undefined : "No issues were detected. This does not prove compliance — review the control assessment for controls that need human verification."}
          />
        ) : (
          <Table className={cn(q.isFetching && "opacity-70")}>
            <THead>
              <TR>
                <TH className="w-20">ID</TH>
                <TH className="w-24">Severity</TH>
                <TH>Finding</TH>
                <TH>Location</TH>
                <TH>Controls</TH>
                <TH>Source</TH>
                <TH>Triage</TH>
              </TR>
            </THead>
            <TBody>
              {q.data!.items.map((f) => (
                <TR key={f.id} className={cn("cursor-pointer", f.suppressed && "opacity-60")} onClick={() => navigate(`/findings/${f.id}`)}>
                  <TD className="font-mono text-xs">{f.display_id}</TD>
                  <TD>
                    <SeverityBadge severity={f.severity} />
                  </TD>
                  <TD className="max-w-md">
                    <div className="font-medium leading-snug">{f.title}</div>
                    <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
                      <span className="font-mono">{f.rule_id}</span>
                      {f.cwe && <span>· {f.cwe}</span>}
                      <span>· {f.confidence} confidence</span>
                      {f.requires_human_review && <HumanReviewBadge />}
                      {f.suppressed && <span className="italic">suppressed: {f.suppression_reason}</span>}
                    </div>
                  </TD>
                  <TD className="max-w-[220px] truncate font-mono text-xs" title={f.file_path ?? ""}>
                    {f.file_path ? `${f.file_path}${f.start_line ? `:${f.start_line}` : ""}` : "repository"}
                  </TD>
                  <TD className="text-xs text-muted-foreground">
                    {f.controls.slice(0, 3).map((c) => `${FRAMEWORK_NAMES[c.framework] ?? c.framework} ${c.ref}`).join(", ")}
                    {f.controls.length > 3 && ` +${f.controls.length - 3}`}
                  </TD>
                  <TD>
                    <OriginBadge origin={f.origin} sources={f.sources} />
                  </TD>
                  <TD>
                    <TriageBadge status={f.triage_status} />
                  </TD>
                </TR>
              ))}
            </TBody>
          </Table>
        )}
      </Card>
      {q.data && (
        <div className="flex items-center justify-between text-sm text-muted-foreground">
          <span>
            {q.data.total} finding{q.data.total === 1 ? "" : "s"}
          </span>
          {pages > 1 && (
            <div className="flex items-center gap-2">
              <Button size="sm" variant="outline" disabled={filters.page! <= 1} onClick={() => update({ page: String(filters.page! - 1) })}>
                Previous
              </Button>
              <span>
                Page {filters.page} of {pages}
              </span>
              <Button size="sm" variant="outline" disabled={filters.page! >= pages} onClick={() => update({ page: String(filters.page! + 1) })}>
                Next
              </Button>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
