import { Tooltip } from "@/components/ui";
import { SEVERITIES, SEVERITY_HEX, cn } from "@/lib/utils";
import type { Severity } from "@/lib/types";

/** Compact stacked bar of severity counts (from real audit summaries). */
export function SeverityBar({ counts, className }: { counts: Partial<Record<Severity, number>>; className?: string }) {
  const total = SEVERITIES.reduce((n, s) => n + (counts[s] ?? 0), 0);
  if (!total) return <span className={cn("text-xs text-muted-foreground", className)}>No findings</span>;
  return (
    <Tooltip content={SEVERITIES.filter((s) => counts[s]).map((s) => `${counts[s]} ${s}`).join(" · ")}>
      <div className={cn("flex items-center gap-2", className)}>
        <div className="flex h-2 flex-1 overflow-hidden rounded-full bg-muted">
          {SEVERITIES.map((s) => (counts[s] ? <div key={s} style={{ width: `${(100 * counts[s]!) / total}%`, background: SEVERITY_HEX[s] }} /> : null))}
        </div>
        <span className="w-8 text-right text-xs tabular-nums text-muted-foreground">{total}</span>
      </div>
    </Tooltip>
  );
}
