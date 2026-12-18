import { useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { Play } from "lucide-react";
import { api } from "@/lib/api";
import type { Repository } from "@/lib/types";
import { Button, Checkbox, Dialog, DialogContent, Label, NativeSelect } from "@/components/ui";
import { newIdempotencyKey } from "@/lib/utils";

const FRAMEWORKS = [
  { id: "soc2", name: "SOC 2", hint: "AICPA Trust Services Criteria" },
  { id: "hipaa", name: "HIPAA", hint: "Security Rule technical / administrative safeguards" },
  { id: "iso27001", name: "ISO 27001", hint: "ISO/IEC 27001:2022 Annex A" },
];

export function StartAuditDialog({ repo, open, onOpenChange }: { repo: Repository; open: boolean; onOpenChange: (o: boolean) => void }) {
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [frameworks, setFrameworks] = useState<string[]>(["soc2", "hipaa", "iso27001"]);
  const [branch, setBranch] = useState<string>("");
  const [mode, setMode] = useState<"auto" | "deterministic">("auto");
  // one key per dialog opening: double-submits return the same audit
  const key = useMemo(() => newIdempotencyKey(), [open]); // eslint-disable-line react-hooks/exhaustive-deps

  const isGit = repo.source_type !== "zip";
  const branches = useQuery({ queryKey: ["branches", repo.id], queryFn: () => api.branches(repo.id), enabled: open && isGit, staleTime: 60_000 });
  const status = useQuery({ queryKey: ["system-status"], queryFn: api.systemStatus, staleTime: 60_000, enabled: open });

  const m = useMutation({
    mutationFn: () => api.createAudit({ repository_id: repo.id, frameworks, branch: isGit ? branch || undefined : undefined, analysis_mode: mode }, key),
    onSuccess: (a) => {
      toast.success("Audit queued");
      qc.invalidateQueries({ queryKey: ["audits"] });
      qc.invalidateQueries({ queryKey: ["dashboard"] });
      onOpenChange(false);
      navigate(`/audits/${a.id}`);
    },
    onError: (e: Error) => toast.error(e.message),
  });

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent title={`Audit ${repo.name}`} description="Static, read-only analysis. Repository code is never executed.">
        <div className="space-y-5">
          <fieldset className="space-y-2">
            <legend className="mb-2 text-sm font-medium">Frameworks</legend>
            {FRAMEWORKS.map((f) => (
              <label key={f.id} htmlFor={`fw-${f.id}`} className="flex cursor-pointer items-start gap-3 rounded-md border p-3 hover:bg-muted/40">
                <Checkbox
                  id={`fw-${f.id}`}
                  checked={frameworks.includes(f.id)}
                  onCheckedChange={(v) => setFrameworks((cur) => (v ? [...cur, f.id] : cur.filter((x) => x !== f.id)))}
                />
                <span>
                  <span className="block text-sm font-medium leading-none">{f.name}</span>
                  <span className="mt-1 block text-xs text-muted-foreground">{f.hint}</span>
                </span>
              </label>
            ))}
          </fieldset>

          {isGit && (
            <div className="space-y-1.5">
              <Label htmlFor="branch">Branch</Label>
              <NativeSelect id="branch" className="w-full" value={branch} onChange={(e) => setBranch(e.target.value)} disabled={branches.isLoading}>
                <option value="">Default ({repo.default_branch ?? "remote HEAD"})</option>
                {branches.data?.branches.map((b) => (
                  <option key={b} value={b}>
                    {b}
                  </option>
                ))}
              </NativeSelect>
              {branches.isError && <p className="text-xs text-destructive">Could not list branches: {(branches.error as Error).message}</p>}
            </div>
          )}

          <div className="space-y-1.5">
            <Label htmlFor="mode">Analysis mode</Label>
            <NativeSelect id="mode" className="w-full" value={mode} onChange={(e) => setMode(e.target.value as "auto" | "deterministic")}>
              <option value="auto">Auto — deterministic scanners + LLM-assisted RAG when configured</option>
              <option value="deterministic">Deterministic only — no data sent to an LLM</option>
            </NativeSelect>
            <p className="text-xs text-muted-foreground">
              {status.data?.llm.configured
                ? `LLM configured (${status.data.llm.model}). Only redacted, retrieved excerpts are sent — never the whole repository.`
                : "No LLM API key is configured on this server, so audits run in deterministic mode."}
            </p>
          </div>

          <div className="flex justify-end gap-2 pt-1">
            <Button variant="outline" onClick={() => onOpenChange(false)}>
              Cancel
            </Button>
            <Button onClick={() => m.mutate()} loading={m.isPending} disabled={frameworks.length === 0}>
              <Play /> Start audit
            </Button>
          </div>
        </div>
      </DialogContent>
    </Dialog>
  );
}
