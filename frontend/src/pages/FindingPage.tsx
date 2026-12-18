import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { Bot, ExternalLink, History, ShieldAlert } from "lucide-react";
import { api } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { PageHeader } from "@/components/Layout";
import { Badge, Button, Card, CardContent, CardDescription, CardHeader, CardTitle, ErrorState, Label, LoadingBlock, NativeSelect, Textarea } from "@/components/ui";
import { HumanReviewBadge, OriginBadge, SeverityBadge, TriageBadge } from "@/components/badges";
import { FRAMEWORK_NAMES, TRIAGE, fmtDate, shortSha } from "@/lib/utils";

/** Renders the redacted, line-numbered evidence snippet (produced server-side) and highlights the flagged lines. */
function Snippet({ text, start, end }: { text: string; start: number | null; end: number | null }) {
  const lines = text.split("\n");
  return (
    <pre className="code-block" aria-label="Evidence snippet">
      {lines.map((l, i) => {
        const m = /^\s*(\d+)\|/.exec(l);
        const n = m ? Number(m[1]) : null;
        const hot = n != null && start != null && n >= start && n <= (end ?? start);
        const body = m ? l.slice(m[0].length) : l;
        return (
          <div key={i} className={hot ? "-mx-3 border-l-2 border-red-500 bg-red-500/10 px-3" : undefined}>
            {n != null && <span className="mr-3 inline-block w-8 select-none text-right text-muted-foreground">{n}</span>}
            {body.split(/(\[REDACTED:[a-z_]+:[0-9a-f]+\])/g).map((part, j) =>
              part.startsWith("[REDACTED:") ? (
                <span key={j} className="rounded bg-amber-200/60 px-0.5 text-amber-900 dark:bg-amber-500/20 dark:text-amber-200" title="Value redacted before storage, display and LLM analysis">
                  {part}
                </span>
              ) : (
                <span key={j}>{part}</span>
              ),
            )}
          </div>
        );
      })}
    </pre>
  );
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div>
      <h3 className="mb-1.5 text-xs font-medium uppercase tracking-wide text-muted-foreground">{title}</h3>
      {children}
    </div>
  );
}

export default function FindingPage() {
  const { id = "" } = useParams();
  const qc = useQueryClient();
  const { can } = useAuth();
  const f = useQuery({ queryKey: ["finding", id], queryFn: () => api.finding(id) });
  const history = useQuery({ queryKey: ["finding-history", id], queryFn: () => api.findingHistory(id) });
  const [triage, setTriage] = useState<string | null>(null);
  const [note, setNote] = useState("");

  const save = useMutation({
    mutationFn: () => api.setTriage(id, triage!, note),
    onSuccess: () => {
      toast.success("Triage status updated");
      setNote("");
      setTriage(null);
      qc.invalidateQueries({ queryKey: ["finding", id] });
      qc.invalidateQueries({ queryKey: ["finding-history", id] });
      qc.invalidateQueries({ queryKey: ["findings"] });
      qc.invalidateQueries({ queryKey: ["report"] });
    },
    onError: (e: Error) => toast.error(e.message),
  });

  if (f.isLoading) return <LoadingBlock rows={8} />;
  if (f.isError) return <ErrorState error={f.error} onRetry={() => f.refetch()} />;
  const d = f.data!;
  const selected = triage ?? d.triage_status;
  const needsNote = selected === "false_positive" || selected === "accepted_risk";

  return (
    <>
      <PageHeader
        breadcrumb={
          <>
            <Link to={`/repositories/${d.audit.repository_id}`} className="hover:underline">
              {d.audit.repository_name}
            </Link>{" "}
            /{" "}
            <Link to={`/audits/${d.audit.id}/findings`} className="hover:underline">
              Audit findings
            </Link>{" "}
            / {d.display_id}
          </>
        }
        title={d.title}
        description={
          <span className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={d.severity} />
            <Badge>{d.confidence} confidence</Badge>
            <OriginBadge origin={d.origin} sources={d.sources} />
            <TriageBadge status={d.triage_status} />
            {d.requires_human_review && <HumanReviewBadge />}
            {d.suppressed && <Badge>suppressed: {d.suppression_reason}</Badge>}
          </span>
        }
      />

      <div className="grid gap-4 lg:grid-cols-3">
        <div className="space-y-4 lg:col-span-2">
          <Card>
            <CardContent className="space-y-5 p-5">
              <Section title="Description">
                <p className="text-sm leading-relaxed">{d.description}</p>
              </Section>
              <Section title="Evidence">
                <p className="mb-2 font-mono text-xs text-muted-foreground">
                  {d.file_path ?? "repository-level"}
                  {d.start_line ? `:${d.start_line}${d.end_line && d.end_line !== d.start_line ? `-${d.end_line}` : ""}` : ""}
                  {d.audit.commit_sha && ` @ ${shortSha(d.audit.commit_sha)}`}
                </p>
                {d.evidence_snippet ? (
                  <Snippet text={d.evidence_snippet} start={d.start_line} end={d.end_line} />
                ) : (
                  <p className="text-sm text-muted-foreground">No code snippet (repository-level or dependency finding).</p>
                )}
              </Section>
              <Section title="Why this was flagged">
                <p className="text-sm leading-relaxed">{d.reasoning}</p>
              </Section>
              {d.impact && (
                <Section title="Potential impact">
                  <p className="text-sm leading-relaxed">{d.impact}</p>
                </Section>
              )}
              <Section title="Remediation">
                <p className="text-sm leading-relaxed">{d.remediation}</p>
              </Section>
              {d.origin === "llm" && (
                <div className="flex gap-2 rounded-md bg-violet-50 p-3 text-sm text-violet-900 dark:bg-violet-950/40 dark:text-violet-200">
                  <Bot className="h-4 w-4 shrink-0" />
                  This finding was proposed by an LLM from retrieved, redacted repository excerpts. Its citation was verified against the repository, but the conclusion
                  must be confirmed by a person.
                </div>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Mapped compliance controls</CardTitle>
              <CardDescription>Why this finding is relevant to each control. A finding indicates a potential gap, not a confirmed violation.</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              {d.control_details.length === 0 && <p className="text-sm text-muted-foreground">Not mapped to a selected framework control.</p>}
              {d.control_details.map((c) => (
                <div key={c.control_id} className="rounded-md border p-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge className="font-mono">
                      {FRAMEWORK_NAMES[c.framework] ?? c.framework} {c.ref}
                    </Badge>
                    <span className="text-sm font-medium">{c.title}</span>
                  </div>
                  <p className="mt-1.5 text-sm text-muted-foreground">{c.description}</p>
                  {c.limitations && <p className="mt-1.5 text-xs italic text-muted-foreground">Limitation: {c.limitations}</p>}
                  <Link className="mt-1.5 inline-block text-xs font-medium text-primary hover:underline" to={`/audits/${d.audit.id}/findings?control_id=${encodeURIComponent(c.control_id)}`}>
                    Other findings for this control
                  </Link>
                </div>
              ))}
            </CardContent>
          </Card>
        </div>

        <div className="space-y-4">
          <Card>
            <CardHeader>
              <CardTitle>Triage</CardTitle>
              <CardDescription>Track remediation. Changes are recorded in the audit log.</CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              <div className="space-y-1.5">
                <Label htmlFor="triage">Status</Label>
                <NativeSelect id="triage" className="w-full" value={selected} onChange={(e) => setTriage(e.target.value)} disabled={!can("member")}>
                  {Object.entries(TRIAGE).map(([k, v]) => (
                    <option key={k} value={k}>
                      {v}
                    </option>
                  ))}
                </NativeSelect>
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="note">Note {needsNote && <span className="text-destructive">(justification required)</span>}</Label>
                <Textarea id="note" value={note} onChange={(e) => setNote(e.target.value)} maxLength={2000} disabled={!can("member")} placeholder="Context for reviewers" />
              </div>
              <Button
                className="w-full"
                onClick={() => save.mutate()}
                loading={save.isPending}
                disabled={!can("member") || selected === d.triage_status || (needsNote && !note.trim())}
              >
                Update status
              </Button>
              {!can("member") && <p className="text-xs text-muted-foreground">Viewers cannot change triage status.</p>}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Details</CardTitle>
            </CardHeader>
            <CardContent>
              <dl className="space-y-2 text-sm">
                {[
                  ["Finding ID", d.display_id],
                  ["Rule", d.rule_id],
                  ["CWE", d.cwe ?? "—"],
                  ["Detected by", d.sources.join(", ")],
                  ["Validation", d.validation_status],
                  ["Priority", `${d.priority_score} (${d.priority_tier.replace("_", " ")})`],
                  ["Fingerprint", d.fingerprint.slice(0, 16)],
                ].map(([k, v]) => (
                  <div key={k} className="flex justify-between gap-3">
                    <dt className="text-muted-foreground">{k}</dt>
                    <dd className="truncate text-right font-mono text-xs leading-5">{v}</dd>
                  </div>
                ))}
              </dl>
              {d.tags.length > 0 && (
                <div className="mt-3 flex flex-wrap gap-1">
                  {d.tags.map((t) => (
                    <Badge key={t} className="text-[11px]">
                      {t}
                    </Badge>
                  ))}
                </div>
              )}
              {d.references.length > 0 && (
                <ul className="mt-3 space-y-1">
                  {d.references.slice(0, 8).map((r) => (
                    <li key={r} className="truncate text-xs">
                      {/^https:\/\//.test(r) ? (
                        <a href={r} target="_blank" rel="noopener noreferrer nofollow" className="inline-flex items-center gap-1 text-primary hover:underline">
                          <ExternalLink className="h-3 w-3" /> {r.replace(/^https:\/\//, "")}
                        </a>
                      ) : (
                        r
                      )}
                    </li>
                  ))}
                </ul>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-1.5">
                <History className="h-4 w-4" /> History
              </CardTitle>
            </CardHeader>
            <CardContent>
              {history.data?.length ? (
                <ol className="space-y-3 border-l pl-4">
                  {history.data.map((h) => (
                    <li key={h.id} className="text-sm">
                      <div>
                        {TRIAGE[h.old_status] ?? h.old_status} → <span className="font-medium">{TRIAGE[h.new_status] ?? h.new_status}</span>
                      </div>
                      {h.note && <p className="text-xs text-muted-foreground">“{h.note}”</p>}
                      <div className="text-xs text-muted-foreground">{fmtDate(h.created_at)}</div>
                    </li>
                  ))}
                </ol>
              ) : (
                <p className="flex items-center gap-1.5 text-sm text-muted-foreground">
                  <ShieldAlert className="h-4 w-4" /> No triage changes yet.
                </p>
              )}
            </CardContent>
          </Card>
        </div>
      </div>
    </>
  );
}
