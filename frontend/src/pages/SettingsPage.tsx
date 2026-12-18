import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { CheckCircle2, Github, UserPlus, XCircle } from "lucide-react";
import { api } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { PageHeader } from "@/components/Layout";
import {
  Badge, Button, Card, CardContent, CardDescription, CardHeader, CardTitle, ErrorState, Input, LoadingBlock, NativeSelect, Table, TBody, TD, TH, THead, TR, Tabs, TabsContent,
  TabsList, TabsTrigger,
} from "@/components/ui";
import { SeverityBadge } from "@/components/badges";
import { fmtDate } from "@/lib/utils";

function Ok({ ok, label }: { ok: boolean; label?: string }) {
  return ok ? (
    <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400">
      <CheckCircle2 className="h-4 w-4" /> {label ?? "OK"}
    </span>
  ) : (
    <span className="inline-flex items-center gap-1 text-destructive">
      <XCircle className="h-4 w-4" /> {label ?? "Unavailable"}
    </span>
  );
}

function SystemTab() {
  const s = useQuery({ queryKey: ["system-status"], queryFn: api.systemStatus });
  if (s.isLoading) return <LoadingBlock rows={6} />;
  if (s.isError) return <ErrorState error={s.error} onRetry={() => s.refetch()} />;
  const d = s.data!;
  const rows: [string, React.ReactNode][] = [
    ["Version", `${d.version} (${d.environment})`],
    ["Database", <Ok ok={d.database.status === "ok"} label={d.database.status === "ok" ? `OK · pgvector ${d.database.pgvector} · ${d.database.latency_ms} ms` : d.database.error} />],
    ["Redis / queue", <Ok ok={d.redis.status === "ok"} label={d.redis.status === "ok" ? `OK${d.queue ? ` · ${d.queue.pending_jobs} pending jobs` : ""}` : d.redis.error} />],
    ["Audit workers", <Ok ok={d.workers.status === "ok"} label={d.workers.status === "ok" ? `${d.workers.count} online` : "No workers responding"} />],
    [
      "Scanners",
      <span className="flex flex-wrap gap-3">
        {Object.entries(d.scanners).map(([k, v]) => (
          <Ok key={k} ok={v} label={k} />
        ))}
      </span>,
    ],
    ["LLM", <span>{d.llm.mode}{d.llm.configured && ` · provider ${d.llm.provider}`}</span>],
    ["Embeddings", <span className="font-mono text-xs">{d.llm.embedding_model}</span>],
    ["OSV advisory lookups", <Ok ok={d.osv.enabled} label={d.osv.enabled ? "Enabled (package names + versions only)" : "Disabled"} />],
    ["GitHub OAuth", <Ok ok={d.github_oauth.configured} label={d.github_oauth.configured ? "Configured" : "Not configured"} />],
  ];
  return (
    <Card>
      <CardHeader>
        <CardTitle>System status</CardTitle>
        <CardDescription>Live health of the services this deployment depends on.</CardDescription>
      </CardHeader>
      <CardContent className="p-0">
        <Table>
          <TBody>
            {rows.map(([k, v]) => (
              <TR key={k}>
                <TD className="w-56 text-muted-foreground">{k}</TD>
                <TD>{v}</TD>
              </TR>
            ))}
          </TBody>
        </Table>
      </CardContent>
    </Card>
  );
}

function GitHubTab() {
  const qc = useQueryClient();
  const { refresh } = useAuth();
  const s = useQuery({ queryKey: ["github-status"], queryFn: api.githubStatus });
  const disconnect = useMutation({
    mutationFn: api.githubDisconnect,
    onSuccess: () => {
      toast.success("GitHub disconnected; the stored token was deleted");
      qc.invalidateQueries({ queryKey: ["github-status"] });
      refresh();
    },
  });
  if (s.isLoading) return <LoadingBlock />;
  if (s.isError) return <ErrorState error={s.error} />;
  const d = s.data!;
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Github className="h-4 w-4" /> GitHub connection
        </CardTitle>
        <CardDescription>
          Requested OAuth scopes: <span className="font-mono">repo read:user</span>. GitHub OAuth apps cannot request read-only private repository access; AutoAudit only
          performs read operations (list repositories, clone). The token is encrypted at rest (Fernet) and never returned by the API.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        {!d.configured ? (
          <p className="text-muted-foreground">GitHub OAuth is not configured on this server (GITHUB_CLIENT_ID / GITHUB_CLIENT_SECRET).</p>
        ) : d.connected ? (
          <>
            <p>
              Connected as <span className="font-medium">{d.login}</span>
              {d.scopes && <span className="text-muted-foreground"> · granted scopes: {d.scopes}</span>}
            </p>
            <Button variant="outline" onClick={() => disconnect.mutate()} loading={disconnect.isPending}>
              Disconnect
            </Button>
          </>
        ) : (
          <Button
            onClick={async () => {
              try {
                window.location.assign((await api.githubLogin()).authorize_url);
              } catch (e) {
                toast.error((e as Error).message);
              }
            }}
          >
            <Github /> Connect GitHub
          </Button>
        )}
      </CardContent>
    </Card>
  );
}

function TeamTab() {
  const { can } = useAuth();
  const qc = useQueryClient();
  const [email, setEmail] = useState("");
  const [role, setRole] = useState("member");
  const members = useQuery({ queryKey: ["members"], queryFn: api.members });
  const log = useQuery({ queryKey: ["audit-log"], queryFn: api.auditLog, enabled: can("admin") });
  const add = useMutation({
    mutationFn: () => api.addMember(email, role),
    onSuccess: () => {
      toast.success("Member added");
      setEmail("");
      qc.invalidateQueries({ queryKey: ["members"] });
    },
    onError: (e: Error) => toast.error(e.message),
  });
  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <CardTitle>Members</CardTitle>
          <CardDescription>Roles: viewer (read), member (upload, audit, triage), admin (members, delete, audit log), owner.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          {can("admin") && (
            <form
              className="flex flex-wrap gap-2"
              onSubmit={(e) => {
                e.preventDefault();
                add.mutate();
              }}
            >
              <Input className="max-w-xs" type="email" placeholder="registered user's email" value={email} onChange={(e) => setEmail(e.target.value)} required aria-label="Email" />
              <NativeSelect value={role} onChange={(e) => setRole(e.target.value)} aria-label="Role">
                <option value="viewer">Viewer</option>
                <option value="member">Member</option>
                <option value="admin">Admin</option>
              </NativeSelect>
              <Button type="submit" loading={add.isPending}>
                <UserPlus /> Add
              </Button>
            </form>
          )}
          {members.isLoading ? (
            <LoadingBlock />
          ) : (
            <Table>
              <THead>
                <TR>
                  <TH>Name</TH>
                  <TH>Email</TH>
                  <TH>Role</TH>
                  <TH>Since</TH>
                </TR>
              </THead>
              <TBody>
                {members.data?.map((m) => (
                  <TR key={m.user_id}>
                    <TD>{m.full_name || "—"}</TD>
                    <TD>{m.email}</TD>
                    <TD>
                      <Badge className="capitalize">{m.role}</Badge>
                    </TD>
                    <TD className="text-xs">{fmtDate(m.since, false)}</TD>
                  </TR>
                ))}
              </TBody>
            </Table>
          )}
        </CardContent>
      </Card>
      {can("admin") && (
        <Card>
          <CardHeader>
            <CardTitle>Security audit log</CardTitle>
            <CardDescription>Most recent 100 security-relevant events in this organization.</CardDescription>
          </CardHeader>
          <CardContent className="max-h-[480px] overflow-y-auto p-0">
            {log.isLoading ? (
              <LoadingBlock className="p-5" />
            ) : (
              <Table>
                <THead>
                  <TR>
                    <TH>Time</TH>
                    <TH>Action</TH>
                    <TH>Target</TH>
                    <TH>IP</TH>
                  </TR>
                </THead>
                <TBody>
                  {log.data?.map((e) => (
                    <TR key={e.id}>
                      <TD className="whitespace-nowrap text-xs">{fmtDate(e.created_at)}</TD>
                      <TD className="font-mono text-xs">{e.action}</TD>
                      <TD className="text-xs text-muted-foreground">{e.target_type ? `${e.target_type} ${e.target_id?.slice(0, 8) ?? ""}` : "—"}</TD>
                      <TD className="font-mono text-xs">{e.ip ?? "—"}</TD>
                    </TR>
                  ))}
                </TBody>
              </Table>
            )}
          </CardContent>
        </Card>
      )}
    </div>
  );
}

function RulesTab() {
  const rules = useQuery({ queryKey: ["rules"], queryFn: api.rules, staleTime: 300_000 });
  const [q, setQ] = useState("");
  if (rules.isLoading) return <LoadingBlock rows={6} />;
  if (rules.isError) return <ErrorState error={rules.error} />;
  const rows = rules.data!.filter((r) => !q || `${r.id} ${r.title} ${r.tags.join(" ")}`.toLowerCase().includes(q.toLowerCase()));
  return (
    <Card>
      <CardHeader>
        <CardTitle>Detection rules</CardTitle>
        <CardDescription>
          {rules.data!.length} built-in rules (plus Semgrep, Bandit and Gitleaks rule sets). Suppress a single line with <span className="font-mono">autoaudit:ignore</span>.
        </CardDescription>
        <Input className="mt-2 max-w-xs" placeholder="Filter rules" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Filter rules" />
      </CardHeader>
      <CardContent className="max-h-[600px] overflow-y-auto p-0">
        <Table>
          <THead>
            <TR>
              <TH>Rule</TH>
              <TH>Severity</TH>
              <TH>Title</TH>
              <TH>False-positive notes</TH>
            </TR>
          </THead>
          <TBody>
            {rows.map((r) => (
              <TR key={r.id}>
                <TD className="font-mono text-xs">{r.id}</TD>
                <TD>
                  <SeverityBadge severity={r.severity} />
                </TD>
                <TD>
                  <div className="font-medium">{r.title}</div>
                  <div className="text-xs text-muted-foreground">{r.cwe}</div>
                </TD>
                <TD className="max-w-sm text-xs text-muted-foreground">{r.false_positive_notes || "—"}</TD>
              </TR>
            ))}
          </TBody>
        </Table>
      </CardContent>
    </Card>
  );
}

export default function SettingsPage() {
  return (
    <>
      <PageHeader title="Settings" description="Deployment status, integrations, team and detection rules." />
      <Tabs defaultValue="system">
        <TabsList>
          <TabsTrigger value="system">System</TabsTrigger>
          <TabsTrigger value="github">GitHub</TabsTrigger>
          <TabsTrigger value="team">Team</TabsTrigger>
          <TabsTrigger value="rules">Rules</TabsTrigger>
        </TabsList>
        <TabsContent value="system">
          <SystemTab />
        </TabsContent>
        <TabsContent value="github">
          <GitHubTab />
        </TabsContent>
        <TabsContent value="team">
          <TeamTab />
        </TabsContent>
        <TabsContent value="rules">
          <RulesTab />
        </TabsContent>
      </Tabs>
    </>
  );
}
