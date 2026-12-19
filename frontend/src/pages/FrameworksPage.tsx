import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { ExternalLink, Search } from "lucide-react";
import { api } from "@/lib/api";
import { PageHeader } from "@/components/Layout";
import { Badge, Card, CardContent, ErrorState, Input, LoadingBlock, Tabs, TabsList, TabsTrigger } from "@/components/ui";
import { cn } from "@/lib/utils";

const ASSESS: Record<string, { label: string; cls: string }> = {
  automatic: { label: "Automatic", cls: "bg-emerald-100 text-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-300" },
  partial: { label: "Partial", cls: "bg-violet-100 text-violet-800 dark:bg-violet-950/60 dark:text-violet-300" },
  requires_human_evidence: { label: "Human evidence", cls: "bg-amber-100 text-amber-800 dark:bg-amber-950/50 dark:text-amber-300" },
  not_assessable: { label: "Not assessable", cls: "bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300" },
};

export default function FrameworksPage() {
  const { id } = useParams();
  const navigate = useNavigate();
  const [q, setQ] = useState("");
  const [assess, setAssess] = useState("");
  const fws = useQuery({ queryKey: ["frameworks"], queryFn: api.frameworks, staleTime: 300_000 });
  const current = id ?? fws.data?.[0]?.id;
  const controls = useQuery({ queryKey: ["framework-controls", current], queryFn: () => api.frameworkControls(current!), enabled: !!current, staleTime: 300_000 });

  if (fws.isLoading) return <LoadingBlock rows={6} />;
  if (fws.isError) return <ErrorState error={fws.error} onRetry={() => fws.refetch()} />;
  const fw = fws.data!.find((f) => f.id === current);
  const rows = (controls.data ?? []).filter(
    (c) => (!assess || c.assessability === assess) && (!q || `${c.ref} ${c.title} ${c.description} ${c.category}`.toLowerCase().includes(q.toLowerCase())),
  );

  return (
    <>
      <PageHeader title="Framework catalogue" description="Controls AutoAudit maps repository evidence to, and how far each can be assessed from code." />
      <Tabs value={current} onValueChange={(v) => navigate(`/frameworks/${v}`)}>
        <TabsList>
          {fws.data!.map((f) => (
            <TabsTrigger key={f.id} value={f.id}>
              {f.name} <span className="text-xs text-muted-foreground">{f.control_count}</span>
            </TabsTrigger>
          ))}
        </TabsList>
      </Tabs>

      {fw && (
        <Card className="mt-4">
          <CardContent className="space-y-2 p-5 text-sm">
            <div className="flex flex-wrap items-baseline justify-between gap-2">
              <div className="font-semibold">
                {fw.full_name} <span className="font-normal text-muted-foreground">· {fw.version}</span>
              </div>
              <a href={fw.source_url} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-xs text-primary hover:underline">
                Official source <ExternalLink className="h-3 w-3" />
              </a>
            </div>
            <p className="text-muted-foreground">{fw.attribution}</p>
            <p className="text-muted-foreground">{fw.disclaimer}</p>
            <div className="flex flex-wrap gap-1.5 pt-1">
              {Object.entries(ASSESS).map(([k, v]) => (
                <button
                  key={k}
                  onClick={() => setAssess(assess === k ? "" : k)}
                  className={cn("rounded-md", assess === k && "ring-2 ring-primary ring-offset-1 ring-offset-background")}
                  aria-pressed={assess === k}
                >
                  <Badge className={v.cls}>
                    {v.label}: {fw.assessability[k] ?? 0}
                  </Badge>
                </button>
              ))}
            </div>
          </CardContent>
        </Card>
      )}

      <div className="my-4 max-w-sm">
        <div className="relative">
          <Search className="absolute left-2.5 top-2.5 h-4 w-4 text-muted-foreground" />
          <Input className="pl-8" placeholder="Search controls" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search controls" />
        </div>
      </div>

      {controls.isLoading ? (
        <LoadingBlock rows={6} />
      ) : controls.isError ? (
        <ErrorState error={controls.error} />
      ) : (
        <div className="space-y-2">
          {rows.map((c) => (
            <details key={c.id} className="group rounded-lg border bg-card">
              <summary className="flex cursor-pointer list-none items-center gap-3 px-4 py-3">
                <span className="w-20 shrink-0 font-mono text-xs font-medium">{c.ref}</span>
                <span className="flex-1 text-sm font-medium">{c.title}</span>
                <Badge className={ASSESS[c.assessability]?.cls}>{ASSESS[c.assessability]?.label ?? c.assessability}</Badge>
              </summary>
              <div className="space-y-3 border-t px-4 py-3 text-sm">
                <p>{c.description}</p>
                {c.objective && (
                  <p className="text-muted-foreground">
                    <span className="font-medium text-foreground">Objective:</span> {c.objective}
                  </p>
                )}
                {c.detection_strategy && (
                  <p className="text-muted-foreground">
                    <span className="font-medium text-foreground">How AutoAudit looks for evidence:</span> {c.detection_strategy}
                  </p>
                )}
                {c.remediation && (
                  <p className="text-muted-foreground">
                    <span className="font-medium text-foreground">Typical remediation:</span> {c.remediation}
                  </p>
                )}
                {c.limitations && <p className="text-xs italic text-muted-foreground">Limitation: {c.limitations}</p>}
                {c.evidence_tags.length > 0 && (
                  <div className="flex flex-wrap gap-1">
                    {c.evidence_tags.map((t) => (
                      <Badge key={t} className="text-[11px]">
                        {t}
                      </Badge>
                    ))}
                  </div>
                )}
                <p className="text-xs text-muted-foreground">
                  Category: {c.category} · <Link to={`/audits`} className="text-primary hover:underline">see audits</Link>
                </p>
              </div>
            </details>
          ))}
          {rows.length === 0 && <p className="text-sm text-muted-foreground">No controls match.</p>}
        </div>
      )}
    </>
  );
}
