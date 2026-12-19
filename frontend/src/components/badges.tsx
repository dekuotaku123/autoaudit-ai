import { Bot, CircleDot, Cpu, ShieldAlert } from "lucide-react";
import { Badge, Tooltip } from "@/components/ui";
import { AUDIT_STATUS, CONTROL_STATUS, SEVERITY_BADGE, TRIAGE, cn } from "@/lib/utils";
import type { ControlStatus, Severity } from "@/lib/types";

export function SeverityBadge({ severity, className }: { severity: Severity; className?: string }) {
  return <Badge className={cn("capitalize", SEVERITY_BADGE[severity], className)}>{severity}</Badge>;
}

export function StatusBadge({ status }: { status: string }) {
  const s = AUDIT_STATUS[status] ?? { label: status, cls: "" };
  return (
    <Badge className={s.cls}>
      {status === "running" && <CircleDot className="h-3 w-3 animate-pulse" />}
      {s.label}
    </Badge>
  );
}

export function ControlStatusBadge({ status }: { status: ControlStatus }) {
  const s = CONTROL_STATUS[status] ?? { label: status, cls: "" };
  return <Badge className={s.cls}>{s.label}</Badge>;
}

export function TriageBadge({ status }: { status: string }) {
  const cls =
    status === "resolved"
      ? "bg-emerald-100 text-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-300"
      : status === "false_positive" || status === "accepted_risk"
        ? "bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-300"
        : status === "in_progress" || status === "acknowledged"
          ? "bg-violet-100 text-violet-800 dark:bg-violet-950/60 dark:text-violet-300"
          : "";
  return <Badge className={cls}>{TRIAGE[status] ?? status}</Badge>;
}

export function OriginBadge({ origin, sources }: { origin: string; sources?: string[] }) {
  if (origin === "llm")
    return (
      <Tooltip content="Proposed by the LLM, verified against cited repository lines. Always requires human review.">
        <Badge className="bg-violet-100 text-violet-800 ring-violet-600/20 dark:bg-violet-950/60 dark:text-violet-300">
          <Bot className="h-3 w-3" /> LLM-assisted
        </Badge>
      </Tooltip>
    );
  return (
    <Tooltip content={`Deterministic detection${sources?.length ? ` by ${sources.join(", ")}` : ""}`}>
      <Badge>
        <Cpu className="h-3 w-3" /> {sources && sources.length > 1 ? `${sources.length} scanners` : (sources?.[0] ?? "scanner")}
      </Badge>
    </Tooltip>
  );
}

export function HumanReviewBadge() {
  return (
    <Badge className="bg-amber-50 text-amber-800 ring-amber-600/20 dark:bg-amber-950/40 dark:text-amber-300">
      <ShieldAlert className="h-3 w-3" /> Human review
    </Badge>
  );
}
