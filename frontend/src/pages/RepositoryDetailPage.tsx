import { useRef, useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { EyeOff, FileCode2, Play, ShieldAlert, Trash2, Upload } from "lucide-react";
import { api } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { PageHeader } from "@/components/Layout";
import {
  Badge, Button, Card, CardContent, CardDescription, CardHeader, CardTitle, Dialog, DialogContent, EmptyState, ErrorState, LoadingBlock, Table, TBody, TD, TH, THead, TR,
  Tabs, TabsContent, TabsList, TabsTrigger,
} from "@/components/ui";
import { StatusBadge } from "@/components/badges";
import { SeverityBar } from "@/components/charts";
import { StartAuditDialog } from "@/components/StartAuditDialog";
import { FRAMEWORK_NAMES, fmtBytes, fmtDate, fmtRelative, shortSha } from "@/lib/utils";

export default function RepositoryDetailPage() {
  const { id = "" } = useParams();
  const [params, setParams] = useSearchParams();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const { can } = useAuth();
  const [confirmDelete, setConfirmDelete] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);

  const repo = useQuery({ queryKey: ["repository", id], queryFn: () => api.repository(id) });
  const audits = useQuery({
    queryKey: ["audits", { repository_id: id }],
    queryFn: () => api.audits({ repository_id: id }),
    refetchInterval: (q) => (q.state.data?.items.some((a) => a.status === "queued" || a.status === "running") ? 3000 : false),
  });
  const snapshots = useQuery({ queryKey: ["snapshots", id], queryFn: () => api.snapshots(id) });
  const files = useQuery({ queryKey: ["files", id], queryFn: () => api.files(id) });

  const startOpen = params.get("audit") === "1";
  const setStartOpen = (o: boolean) => setParams(o ? { audit: "1" } : {}, { replace: true });

  const del = useMutation({
    mutationFn: () => api.deleteRepository(id),
    onSuccess: () => {
      toast.success("Repository deleted");
      qc.invalidateQueries({ queryKey: ["repositories"] });
      qc.invalidateQueries({ queryKey: ["dashboard"] });
      navigate("/repositories");
    },
    onError: (e: Error) => toast.error(e.message),
  });
  const newVersion = useMutation({
    mutationFn: (f: File) => api.uploadSnapshot(id, f),
    onSuccess: () => {
      toast.success("New version uploaded — start an audit to analyse it");
      qc.invalidateQueries({ queryKey: ["snapshots", id] });
      setStartOpen(true);
    },
    onError: (e: Error) => toast.error(e.message),
  });

  if (repo.isLoading) return <LoadingBlock rows={6} />;
  if (repo.isError) return <ErrorState error={repo.error} onRetry={() => repo.refetch()} />;
  const r = repo.data!;
  const completed = audits.data?.items.filter((a) => a.status === "completed" || a.status === "completed_with_errors") ?? [];

  return (
    <>
      <PageHeader
        breadcrumb={
          <Link to="/repositories" className="hover:underline">
            Repositories
          </Link>
        }
        title={r.name}
        description={r.source_url ?? r.description ?? "ZIP upload"}
        actions={
          <>
            {can("member") && r.source_type === "zip" && (
              <>
                <input
                  ref={fileRef}
                  type="file"
                  accept=".zip"
                  className="hidden"
                  onChange={(e) => {
                    const f = e.target.files?.[0];
                    if (f) newVersion.mutate(f);
                    e.target.value = "";
                  }}
                />
                <Button variant="outline" onClick={() => fileRef.current?.click()} loading={newVersion.isPending}>
                  <Upload /> Upload new version
                </Button>
              </>
            )}
            {can("admin") && (
              <Button variant="outline" onClick={() => setConfirmDelete(true)} aria-label="Delete repository">
                <Trash2 />
              </Button>
            )}
            {can("member") && (
              <Button onClick={() => setStartOpen(true)}>
                <Play /> Start audit
              </Button>
            )}
          </>
        }
      />

      <div className="mb-6 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card>
          <CardContent className="p-5">
            <div className="text-xs text-muted-foreground">Source</div>
            <div className="mt-1 font-medium capitalize">{r.source_type === "zip" ? "ZIP archive" : r.source_type}</div>
            {r.default_branch && <div className="text-xs text-muted-foreground">default branch {r.default_branch}</div>}
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-5">
            <div className="text-xs text-muted-foreground">Latest snapshot</div>
            <div className="mt-1 font-mono text-sm">{shortSha(r.latest_snapshot?.commit_sha ?? r.latest_snapshot?.tree_hash)}</div>
            <div className="text-xs text-muted-foreground">
              {r.latest_snapshot ? `${r.latest_snapshot.file_count} files · ${fmtBytes(r.latest_snapshot.total_bytes)}` : "—"}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-5">
            <div className="text-xs text-muted-foreground">Languages</div>
            <div className="mt-1.5 flex flex-wrap gap-1">
              {Object.entries(r.latest_snapshot?.languages ?? {})
                .sort((a, b) => b[1] - a[1])
                .slice(0, 6)
                .map(([l, n]) => (
                  <Badge key={l}>
                    {l} <span className="text-muted-foreground">{n}</span>
                  </Badge>
                ))}
              {!Object.keys(r.latest_snapshot?.languages ?? {}).length && <span className="text-sm text-muted-foreground">Known after first audit</span>}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-5">
            <div className="text-xs text-muted-foreground">Audits</div>
            <div className="mt-1 font-display text-[28px] leading-tight tabular-nums">{r.audit_count}</div>
          </CardContent>
        </Card>
      </div>

      <Tabs defaultValue="audits">
        <TabsList>
          <TabsTrigger value="audits">Audit history</TabsTrigger>
          <TabsTrigger value="files">Files</TabsTrigger>
          <TabsTrigger value="snapshots">Snapshots</TabsTrigger>
        </TabsList>

        <TabsContent value="audits">
          <Card>
            {audits.isLoading ? (
              <LoadingBlock className="p-5" />
            ) : audits.isError ? (
              <ErrorState error={audits.error} className="m-5" />
            ) : audits.data!.items.length === 0 ? (
              <EmptyState
                className="m-5"
                title="No audits yet"
                description="Start an audit to scan this repository."
                action={
                  can("member") && (
                    <Button onClick={() => setStartOpen(true)}>
                      <Play /> Start audit
                    </Button>
                  )
                }
              />
            ) : (
              <Table>
                <THead>
                  <TR>
                    <TH>Started</TH>
                    <TH>Frameworks</TH>
                    <TH>Commit / tree</TH>
                    <TH>Mode</TH>
                    <TH className="w-48">Findings</TH>
                    <TH>Status</TH>
                    <TH />
                  </TR>
                </THead>
                <TBody>
                  {audits.data!.items.map((a, i) => {
                    const prev = audits.data!.items.slice(i + 1).find((x) => x.status === "completed" || x.status === "completed_with_errors");
                    return (
                      <TR key={a.id} className="cursor-pointer" onClick={() => navigate(`/audits/${a.id}`)}>
                        <TD className="whitespace-nowrap">{fmtDate(a.created_at)}</TD>
                        <TD>{a.frameworks.map((f) => FRAMEWORK_NAMES[f] ?? f).join(", ")}</TD>
                        <TD className="font-mono text-xs">{shortSha(a.commit_sha)}</TD>
                        <TD className="text-xs text-muted-foreground">{a.llm_mode_used ?? a.analysis_mode}</TD>
                        <TD>
                          {a.summary?.by_severity ? <SeverityBar counts={a.summary.by_severity} /> : <span className="text-xs text-muted-foreground">{a.progress}%</span>}
                        </TD>
                        <TD>
                          <StatusBadge status={a.status} />
                        </TD>
                        <TD className="text-right">
                          {prev && (a.status === "completed" || a.status === "completed_with_errors") && (
                            <Link
                              onClick={(e) => e.stopPropagation()}
                              to={`/audits/${a.id}/compare?base=${prev.id}`}
                              className="text-xs font-medium text-primary hover:underline"
                            >
                              Compare with previous
                            </Link>
                          )}
                        </TD>
                      </TR>
                    );
                  })}
                </TBody>
              </Table>
            )}
          </Card>
          {completed.length >= 2 && <p className="mt-2 text-xs text-muted-foreground">Comparisons match findings by a stable fingerprint (rule, file, flagged line content).</p>}
        </TabsContent>

        <TabsContent value="files">
          <Card>
            <CardHeader>
              <CardTitle>File inventory</CardTitle>
              <CardDescription>
                Metadata only. Sensitive files (e.g. .env, private keys) are scanned for secrets but never indexed for retrieval or sent to an LLM.
              </CardDescription>
            </CardHeader>
            <CardContent className="p-0">
              {files.isLoading ? (
                <LoadingBlock className="p-5" />
              ) : !files.data?.files.length ? (
                <EmptyState className="m-5" icon={FileCode2} title="No inventory yet" description="The file inventory is recorded during the first audit." />
              ) : (
                <div className="max-h-[520px] overflow-y-auto">
                  <Table>
                    <THead>
                      <TR>
                        <TH>Path</TH>
                        <TH>Language</TH>
                        <TH className="text-right">Lines</TH>
                        <TH className="text-right">Size</TH>
                        <TH>Indexing</TH>
                      </TR>
                    </THead>
                    <TBody>
                      {files.data.files.map((f) => (
                        <TR key={f.path}>
                          <TD className="font-mono text-xs">{f.path}</TD>
                          <TD className="text-xs">{f.language ?? "—"}</TD>
                          <TD className="text-right text-xs tabular-nums">{f.line_count ?? "—"}</TD>
                          <TD className="text-right text-xs tabular-nums">{fmtBytes(f.size_bytes)}</TD>
                          <TD className="text-xs">
                            {f.sensitive ? (
                              <Badge className="bg-amber-100 text-amber-800 dark:bg-amber-950/50 dark:text-amber-300">
                                <ShieldAlert className="h-3 w-3" /> sensitive — not indexed
                              </Badge>
                            ) : f.excluded_reason ? (
                              <span className="flex items-center gap-1 text-muted-foreground">
                                <EyeOff className="h-3 w-3" /> {f.excluded_reason}
                              </span>
                            ) : f.indexed ? (
                              "indexed"
                            ) : (
                              <span className="text-muted-foreground">not indexed</span>
                            )}
                          </TD>
                        </TR>
                      ))}
                    </TBody>
                  </Table>
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        <TabsContent value="snapshots">
          <Card>
            {snapshots.isLoading ? (
              <LoadingBlock className="p-5" />
            ) : (
              <Table>
                <THead>
                  <TR>
                    <TH>Created</TH>
                    <TH>Commit</TH>
                    <TH>Tree hash</TH>
                    <TH>Branch</TH>
                    <TH className="text-right">Files</TH>
                    <TH>Embeddings</TH>
                    <TH>Status</TH>
                  </TR>
                </THead>
                <TBody>
                  {snapshots.data?.map((s) => (
                    <TR key={s.id}>
                      <TD className="whitespace-nowrap">{fmtRelative(s.created_at)}</TD>
                      <TD className="font-mono text-xs">{shortSha(s.commit_sha)}</TD>
                      <TD className="font-mono text-xs">{shortSha(s.tree_hash)}</TD>
                      <TD className="text-xs">{s.branch ?? "—"}</TD>
                      <TD className="text-right tabular-nums">{s.file_count}</TD>
                      <TD className="text-xs">{s.indexed ? s.embedding_model : "—"}</TD>
                      <TD>
                        <Badge>{s.status}</Badge>
                      </TD>
                    </TR>
                  ))}
                </TBody>
              </Table>
            )}
          </Card>
        </TabsContent>
      </Tabs>

      <StartAuditDialog repo={r} open={startOpen} onOpenChange={setStartOpen} />
      <Dialog open={confirmDelete} onOpenChange={setConfirmDelete}>
        <DialogContent title="Delete repository?" description={`This permanently deletes “${r.name}”, its uploaded archives, index and all audits, findings and reports.`}>
          <div className="flex justify-end gap-2">
            <Button variant="outline" onClick={() => setConfirmDelete(false)}>
              Cancel
            </Button>
            <Button variant="destructive" loading={del.isPending} onClick={() => del.mutate()}>
              Delete permanently
            </Button>
          </div>
        </DialogContent>
      </Dialog>
    </>
  );
}
