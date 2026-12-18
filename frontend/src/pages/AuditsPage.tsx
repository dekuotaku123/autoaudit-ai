import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { ListChecks } from "lucide-react";
import { api } from "@/lib/api";
import { PageHeader } from "@/components/Layout";
import { Button, Card, EmptyState, ErrorState, LoadingBlock, NativeSelect, Table, TBody, TD, TH, THead, TR } from "@/components/ui";
import { StatusBadge } from "@/components/badges";
import { SeverityBar } from "@/components/charts";
import { FRAMEWORK_NAMES, fmtDate, fmtDuration, shortSha } from "@/lib/utils";

export default function AuditsPage() {
  const navigate = useNavigate();
  const [status, setStatus] = useState("");
  const [page, setPage] = useState(1);
  const q = useQuery({
    queryKey: ["audits", { status, page }],
    queryFn: () => api.audits({ status: status || undefined, page, page_size: 25 }),
    refetchInterval: (query) => (query.state.data?.items.some((a) => a.status === "queued" || a.status === "running") ? 3000 : false),
  });
  const pages = q.data ? Math.max(1, Math.ceil(q.data.total / q.data.page_size)) : 1;

  return (
    <>
      <PageHeader
        title="Audits"
        description="All audit runs in your organization."
        actions={
          <NativeSelect
            value={status}
            onChange={(e) => {
              setStatus(e.target.value);
              setPage(1);
            }}
            aria-label="Filter by status"
          >
            <option value="">All statuses</option>
            {["queued", "running", "completed", "completed_with_errors", "failed", "cancelled"].map((s) => (
              <option key={s} value={s}>
                {s.replace(/_/g, " ")}
              </option>
            ))}
          </NativeSelect>
        }
      />
      <Card>
        {q.isLoading ? (
          <LoadingBlock className="p-5" rows={6} />
        ) : q.isError ? (
          <ErrorState className="m-5" error={q.error} onRetry={() => q.refetch()} />
        ) : q.data!.items.length === 0 ? (
          <EmptyState className="m-5" icon={ListChecks} title="No audits" description="Start an audit from a repository page." />
        ) : (
          <Table>
            <THead>
              <TR>
                <TH>Repository</TH>
                <TH>Started</TH>
                <TH>Frameworks</TH>
                <TH>Commit</TH>
                <TH>Duration</TH>
                <TH className="w-48">Findings</TH>
                <TH>Status</TH>
              </TR>
            </THead>
            <TBody>
              {q.data!.items.map((a) => (
                <TR key={a.id} className="cursor-pointer" onClick={() => navigate(`/audits/${a.id}`)}>
                  <TD className="font-medium">{a.repository_name}</TD>
                  <TD className="whitespace-nowrap">{fmtDate(a.created_at)}</TD>
                  <TD className="text-xs">{a.frameworks.map((f) => FRAMEWORK_NAMES[f] ?? f).join(", ")}</TD>
                  <TD className="font-mono text-xs">{shortSha(a.commit_sha)}</TD>
                  <TD className="text-xs tabular-nums">
                    {a.started_at && a.finished_at ? fmtDuration(new Date(a.finished_at).getTime() - new Date(a.started_at).getTime()) : "—"}
                  </TD>
                  <TD>{a.summary?.by_severity ? <SeverityBar counts={a.summary.by_severity} /> : <span className="text-xs text-muted-foreground">{a.progress}%</span>}</TD>
                  <TD>
                    <StatusBadge status={a.status} />
                  </TD>
                </TR>
              ))}
            </TBody>
          </Table>
        )}
      </Card>
      {pages > 1 && (
        <div className="mt-4 flex items-center justify-end gap-2 text-sm">
          <Button size="sm" variant="outline" disabled={page <= 1} onClick={() => setPage(page - 1)}>
            Previous
          </Button>
          <span className="text-muted-foreground">
            Page {page} of {pages}
          </span>
          <Button size="sm" variant="outline" disabled={page >= pages} onClick={() => setPage(page + 1)}>
            Next
          </Button>
        </div>
      )}
    </>
  );
}
