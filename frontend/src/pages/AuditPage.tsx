import { Link, useNavigate, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { Ban, Download, FileJson, FileText, Globe } from "lucide-react";
import * as DropdownMenu from "@radix-ui/react-dropdown-menu";
import { api, exportUrl } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { PageHeader } from "@/components/Layout";
import { Button, ErrorState, LoadingBlock, Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui";
import { StatusBadge } from "@/components/badges";
import { FRAMEWORK_NAMES, TERMINAL, fmtDate, shortSha } from "@/lib/utils";
import AuditOverview from "./audit/AuditOverview";
import FindingsExplorer from "./audit/FindingsExplorer";
import ControlsView from "./audit/ControlsView";
import ReportView from "./audit/ReportView";
import CompareView from "./audit/CompareView";

const TABS = ["overview", "findings", "controls", "report", "compare"] as const;

export default function AuditPage() {
  const { id = "", tab = "overview" } = useParams();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const { can } = useAuth();

  const audit = useQuery({
    queryKey: ["audit", id],
    queryFn: () => api.audit(id),
    refetchInterval: (q) => (q.state.data && !TERMINAL.has(q.state.data.status) ? 2500 : false),
  });
  const cancel = useMutation({
    mutationFn: () => api.cancelAudit(id),
    onSuccess: () => {
      toast.info("Cancellation requested — the pipeline stops at the next safe checkpoint.");
      qc.invalidateQueries({ queryKey: ["audit", id] });
    },
    onError: (e: Error) => toast.error(e.message),
  });

  if (audit.isLoading) return <LoadingBlock rows={8} />;
  if (audit.isError) return <ErrorState error={audit.error} onRetry={() => audit.refetch()} />;
  const a = audit.data!;
  const done = a.status === "completed" || a.status === "completed_with_errors";
  const active = !TERMINAL.has(a.status);
  const current = (TABS as readonly string[]).includes(tab) ? tab : "overview";

  return (
    <>
      <PageHeader
        breadcrumb={
          <>
            <Link to="/audits" className="hover:underline">
              Audits
            </Link>{" "}
            /{" "}
            <Link to={`/repositories/${a.repository_id}`} className="hover:underline">
              {a.repository_name}
            </Link>
          </>
        }
        title={
          <span className="flex items-center gap-3">
            Audit of {a.repository_name} <StatusBadge status={a.status} />
          </span>
        }
        description={
          <>
            {a.frameworks.map((f) => FRAMEWORK_NAMES[f] ?? f).join(" · ")} · started {fmtDate(a.created_at)}
            {a.commit_sha && (
              <>
                {" "}
                · commit <span className="font-mono">{shortSha(a.commit_sha)}</span>
              </>
            )}
            {a.llm_mode_used && <> · {a.llm_mode_used === "deterministic" ? "deterministic analysis" : `LLM: ${a.llm_mode_used}`}</>}
          </>
        }
        actions={
          <>
            {active && can("member") && (
              <Button variant="outline" onClick={() => cancel.mutate()} loading={cancel.isPending} disabled={a.cancel_requested}>
                <Ban /> {a.cancel_requested ? "Cancelling…" : "Cancel audit"}
              </Button>
            )}
            {done && (
              <DropdownMenu.Root>
                <DropdownMenu.Trigger asChild>
                  <Button>
                    <Download /> Export
                  </Button>
                </DropdownMenu.Trigger>
                <DropdownMenu.Portal>
                  <DropdownMenu.Content align="end" sideOffset={6} className="z-50 min-w-[200px] rounded-md border bg-card p-1 text-sm shadow-lg">
                    {[
                      { fmt: "pdf" as const, label: "PDF report", icon: FileText },
                      { fmt: "json" as const, label: "JSON (machine-readable)", icon: FileJson },
                      { fmt: "html" as const, label: "HTML report", icon: Globe },
                    ].map(({ fmt, label, icon: Icon }) => (
                      <DropdownMenu.Item key={fmt} asChild>
                        <a
                          href={exportUrl(a.id, fmt)}
                          target={fmt === "html" ? "_blank" : undefined}
                          rel="noopener noreferrer"
                          download={fmt === "html" ? undefined : ""}
                          className="flex cursor-pointer items-center gap-2 rounded-sm px-2.5 py-1.5 outline-none data-[highlighted]:bg-accent"
                        >
                          <Icon className="h-4 w-4" /> {label}
                        </a>
                      </DropdownMenu.Item>
                    ))}
                  </DropdownMenu.Content>
                </DropdownMenu.Portal>
              </DropdownMenu.Root>
            )}
          </>
        }
      />

      <Tabs value={current} onValueChange={(v) => navigate(`/audits/${id}${v === "overview" ? "" : `/${v}`}`, { replace: true })}>
        <TabsList>
          <TabsTrigger value="overview">Overview</TabsTrigger>
          <TabsTrigger value="findings" disabled={!done}>
            Findings{done && a.summary?.total_findings != null ? ` (${a.summary.total_findings})` : ""}
          </TabsTrigger>
          <TabsTrigger value="controls" disabled={!done}>
            Controls
          </TabsTrigger>
          <TabsTrigger value="report" disabled={!done}>
            Report
          </TabsTrigger>
          <TabsTrigger value="compare" disabled={!done}>
            Compare
          </TabsTrigger>
        </TabsList>
        <TabsContent value="overview">
          <AuditOverview audit={a} />
        </TabsContent>
        {done && (
          <>
            <TabsContent value="findings">
              <FindingsExplorer audit={a} />
            </TabsContent>
            <TabsContent value="controls">
              <ControlsView audit={a} />
            </TabsContent>
            <TabsContent value="report">
              <ReportView audit={a} />
            </TabsContent>
            <TabsContent value="compare">
              <CompareView audit={a} />
            </TabsContent>
          </>
        )}
      </Tabs>
    </>
  );
}
