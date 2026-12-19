import { useEffect, useRef, useState, type FormEvent } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { FileArchive, FolderGit2, Github, GitBranch, Lock, Plus, Search, Upload } from "lucide-react";
import { api } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { PageHeader } from "@/components/Layout";
import {
  Badge, Button, Card, CardContent, Dialog, DialogContent, EmptyState, ErrorState, Input, Label, LoadingBlock, Tabs, TabsContent, TabsList, TabsTrigger, Textarea,
} from "@/components/ui";
import { StatusBadge } from "@/components/badges";
import { SeverityBar } from "@/components/charts";
import { fmtBytes, fmtRelative } from "@/lib/utils";
import type { Repository } from "@/lib/types";

const MAX_MB = 100;

function SourceIcon({ repo }: { repo: Repository }) {
  if (repo.source_type === "github") return <Github className="h-4 w-4" />;
  if (repo.source_type === "git") return <GitBranch className="h-4 w-4" />;
  return <FileArchive className="h-4 w-4" />;
}

function AddRepositoryDialog({ open, onOpenChange, initialUrl = "" }: { open: boolean; onOpenChange: (o: boolean) => void; initialUrl?: string }) {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const { me } = useAuth();
  const [file, setFile] = useState<File | null>(null);
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [url, setUrl] = useState(initialUrl);
  const [branch, setBranch] = useState("");
  const [drag, setDrag] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);

  const done = (r: Repository) => {
    toast.success(`Repository “${r.name}” added`);
    qc.invalidateQueries({ queryKey: ["repositories"] });
    qc.invalidateQueries({ queryKey: ["dashboard"] });
    onOpenChange(false);
    navigate(`/repositories/${r.id}?audit=1`);
  };

  const upload = useMutation({ mutationFn: () => api.uploadRepository(file!, name.trim(), description), onSuccess: done, onError: (e: Error) => toast.error(e.message) });
  const connect = useMutation({
    mutationFn: (source: "git" | "github") => api.connectRepository({ url: url.trim(), branch: branch.trim() || undefined, name: name.trim() || undefined, description, source }),
    onSuccess: done,
    onError: (e: Error) => toast.error(e.message),
  });
  const gh = useQuery({ queryKey: ["github-repos"], queryFn: api.githubRepos, enabled: open && !!me?.github_connected, staleTime: 60_000 });

  const pick = (f: File | undefined) => {
    if (!f) return;
    if (!f.name.toLowerCase().endsWith(".zip")) return toast.error("Only .zip archives are accepted.");
    if (f.size > MAX_MB * 1024 * 1024) return toast.error(`Archive exceeds ${MAX_MB} MB.`);
    setFile(f);
    if (!name) setName(f.name.replace(/\.zip$/i, ""));
  };

  const submitZip = (e: FormEvent) => {
    e.preventDefault();
    if (file && name.trim()) upload.mutate();
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent title="Add repository" description="Repository contents are treated as untrusted input and are never executed." className="max-w-xl">
        <Tabs defaultValue={initialUrl ? "git" : "zip"}>
          <TabsList className="w-full">
            <TabsTrigger value="zip" className="flex-1">
              <Upload className="h-3.5 w-3.5" /> Upload ZIP
            </TabsTrigger>
            <TabsTrigger value="git" className="flex-1">
              <GitBranch className="h-3.5 w-3.5" /> Git URL
            </TabsTrigger>
            <TabsTrigger value="github" className="flex-1">
              <Github className="h-3.5 w-3.5" /> GitHub
            </TabsTrigger>
          </TabsList>

          <TabsContent value="zip">
            <form className="space-y-4" onSubmit={submitZip}>
              <div
                role="button"
                tabIndex={0}
                onClick={() => inputRef.current?.click()}
                onKeyDown={(e) => (e.key === "Enter" || e.key === " ") && inputRef.current?.click()}
                onDragOver={(e) => {
                  e.preventDefault();
                  setDrag(true);
                }}
                onDragLeave={() => setDrag(false)}
                onDrop={(e) => {
                  e.preventDefault();
                  setDrag(false);
                  pick(e.dataTransfer.files[0]);
                }}
                className={`flex cursor-pointer flex-col items-center justify-center rounded-lg border-2 border-dashed px-4 py-8 text-center transition-colors ${drag ? "border-primary bg-primary/5" : "hover:bg-muted/40"}`}
              >
                <FileArchive className="mb-2 h-8 w-8 text-muted-foreground" />
                {file ? (
                  <p className="text-sm font-medium">
                    {file.name} <span className="font-normal text-muted-foreground">({fmtBytes(file.size)})</span>
                  </p>
                ) : (
                  <>
                    <p className="text-sm font-medium">Drop a .zip archive or click to browse</p>
                    <p className="mt-1 text-xs text-muted-foreground">Up to {MAX_MB} MB. Archives are checked for path traversal, links and ZIP bombs.</p>
                  </>
                )}
                <input ref={inputRef} type="file" accept=".zip,application/zip" className="hidden" onChange={(e) => pick(e.target.files?.[0])} />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="zip-name">Name</Label>
                <Input id="zip-name" value={name} onChange={(e) => setName(e.target.value)} maxLength={200} required />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="zip-desc">Description (optional)</Label>
                <Textarea id="zip-desc" value={description} onChange={(e) => setDescription(e.target.value)} maxLength={500} />
              </div>
              <div className="flex justify-end">
                <Button type="submit" loading={upload.isPending} disabled={!file || !name.trim()}>
                  Upload
                </Button>
              </div>
            </form>
          </TabsContent>

          <TabsContent value="git">
            <form
              className="space-y-4"
              onSubmit={(e) => {
                e.preventDefault();
                connect.mutate("git");
              }}
            >
              <div className="space-y-1.5">
                <Label htmlFor="git-url">Public HTTPS URL</Label>
                <Input id="git-url" placeholder="https://github.com/owner/repo" value={url} onChange={(e) => setUrl(e.target.value)} required />
                <p className="text-xs text-muted-foreground">HTTPS only; github.com, gitlab.com and bitbucket.org by default. Credentials in URLs are rejected.</p>
              </div>
              <div className="grid gap-4 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <Label htmlFor="git-branch">Branch (optional)</Label>
                  <Input id="git-branch" placeholder="main" value={branch} onChange={(e) => setBranch(e.target.value)} />
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="git-name">Display name (optional)</Label>
                  <Input id="git-name" value={name} onChange={(e) => setName(e.target.value)} />
                </div>
              </div>
              <div className="flex justify-end">
                <Button type="submit" loading={connect.isPending} disabled={!url.trim()}>
                  Connect
                </Button>
              </div>
            </form>
          </TabsContent>

          <TabsContent value="github">
            {!me?.github_oauth_available ? (
              <EmptyState
                icon={Github}
                title="GitHub OAuth is not configured"
                description="An administrator must set GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET on the server. Public repositories can still be added via Git URL."
              />
            ) : !me.github_connected ? (
              <EmptyState
                icon={Github}
                title="Connect your GitHub account"
                description="Grants read access to repositories you choose to audit. The token is encrypted at rest and can be revoked at any time."
                action={
                  <Button
                    onClick={async () => {
                      try {
                        const { authorize_url } = await api.githubLogin();
                        window.location.assign(authorize_url);
                      } catch (e) {
                        toast.error((e as Error).message);
                      }
                    }}
                  >
                    <Github /> Connect GitHub
                  </Button>
                }
              />
            ) : gh.isLoading ? (
              <LoadingBlock />
            ) : gh.isError ? (
              <ErrorState error={gh.error} onRetry={() => gh.refetch()} />
            ) : (
              <ul className="max-h-80 divide-y overflow-y-auto rounded-md border">
                {gh.data?.map((r) => (
                  <li key={r.full_name} className="flex items-center justify-between gap-3 px-3 py-2.5">
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5 truncate text-sm font-medium">
                        {r.private && <Lock className="h-3.5 w-3.5 text-muted-foreground" />} {r.full_name}
                      </div>
                      <div className="text-xs text-muted-foreground">
                        {r.default_branch} · updated {fmtRelative(r.updated_at)}
                      </div>
                    </div>
                    <Button
                      size="sm"
                      variant="outline"
                      loading={connect.isPending && url === r.html_url}
                      onClick={() => {
                        setUrl(r.html_url);
                        setName(r.full_name);
                        api
                          .connectRepository({ url: r.html_url, name: r.full_name, source: "github" })
                          .then(done)
                          .catch((e: Error) => toast.error(e.message));
                      }}
                    >
                      Add
                    </Button>
                  </li>
                ))}
              </ul>
            )}
          </TabsContent>
        </Tabs>
      </DialogContent>
    </Dialog>
  );
}

export default function RepositoriesPage() {
  const [params, setParams] = useSearchParams();
  const [q, setQ] = useState("");
  const { can } = useAuth();
  const open = params.get("add") === "1";
  const prefillUrl = params.get("url") ?? "";
  const setOpen = (o: boolean) => setParams(o ? { add: "1" } : {}, { replace: true });
  const repos = useQuery({ queryKey: ["repositories", q], queryFn: () => api.repositories(q || undefined) });

  useEffect(() => {
    if (params.get("github") === "connected") {
      toast.success("GitHub account connected");
      setParams({ add: "1" }, { replace: true });
    }
  }, [params, setParams]);

  return (
    <>
      <PageHeader
        title="Repositories"
        description="Uploaded archives and connected Git repositories in your organization."
        actions={
          can("member") && (
            <Button onClick={() => setOpen(true)}>
              <Plus /> Add repository
            </Button>
          )
        }
      />
      <div className="mb-4 max-w-sm">
        <div className="relative">
          <Search className="absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
          <Input className="pl-8" placeholder="Search repositories" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search repositories" />
        </div>
      </div>

      {repos.isLoading ? (
        <LoadingBlock rows={4} />
      ) : repos.isError ? (
        <ErrorState error={repos.error} onRetry={() => repos.refetch()} />
      ) : repos.data!.items.length === 0 ? (
        <EmptyState
          icon={FolderGit2}
          title={q ? "No repositories match your search" : "No repositories yet"}
          description={q ? undefined : "Upload a ZIP archive or connect a Git repository to run your first compliance audit."}
          action={
            !q && can("member") ? (
              <Button onClick={() => setOpen(true)}>
                <Plus /> Add repository
              </Button>
            ) : undefined
          }
        />
      ) : (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {repos.data!.items.map((r) => (
            <Link key={r.id} to={`/repositories/${r.id}`}>
              <Card className="h-full transition-colors hover:border-primary/40">
                <CardContent className="flex h-full flex-col gap-3 p-5">
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex min-w-0 items-center gap-2">
                      <SourceIcon repo={r} />
                      <span className="truncate font-medium">{r.name}</span>
                    </div>
                    {r.is_demo && <Badge className="bg-amber-100 text-amber-800 dark:bg-amber-950/50 dark:text-amber-300">Demo</Badge>}
                  </div>
                  <p className="line-clamp-2 min-h-[2.5rem] text-sm text-muted-foreground">{r.description || r.source_url || "ZIP upload"}</p>
                  <div className="mt-auto space-y-2">
                    {r.last_audit?.summary?.by_severity ? (
                      <SeverityBar counts={r.last_audit.summary.by_severity} />
                    ) : (
                      <p className="text-xs text-muted-foreground">Not audited yet</p>
                    )}
                    <div className="flex items-center justify-between text-xs text-muted-foreground">
                      <span>
                        {r.audit_count} audit{r.audit_count === 1 ? "" : "s"} · updated {fmtRelative(r.updated_at)}
                      </span>
                      {r.last_audit && <StatusBadge status={r.last_audit.status} />}
                    </div>
                  </div>
                </CardContent>
              </Card>
            </Link>
          ))}
        </div>
      )}
      {/* A URL handed over from the homepage pre-fills the Git tab; the key remounts the dialog for a new URL. */}
      <AddRepositoryDialog key={prefillUrl} open={open} onOpenChange={setOpen} initialUrl={prefillUrl} />
    </>
  );
}
