import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";
import type { ControlStatus, Severity } from "./types";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

/** Severity colours: fixed hues (also used by charts) with dark-mode aware badge classes. */
export const SEVERITY_HEX: Record<Severity, string> = {
  critical: "#f0186f",
  high: "#f97316",
  medium: "#eab308",
  low: "#8b3dff",
  info: "#64748b",
};

export const SEVERITY_BADGE: Record<Severity, string> = {
  critical: "bg-red-100 text-red-800 ring-red-600/20 dark:bg-red-950/60 dark:text-red-300 dark:ring-red-500/30",
  high: "bg-orange-100 text-orange-800 ring-orange-600/20 dark:bg-orange-950/60 dark:text-orange-300 dark:ring-orange-500/30",
  medium: "bg-yellow-100 text-yellow-800 ring-yellow-600/20 dark:bg-yellow-950/50 dark:text-yellow-300 dark:ring-yellow-500/30",
  low: "bg-violet-100 text-violet-800 ring-violet-600/20 dark:bg-violet-950/60 dark:text-violet-300 dark:ring-violet-500/30",
  info: "bg-slate-100 text-slate-700 ring-slate-500/20 dark:bg-slate-800 dark:text-slate-300 dark:ring-slate-500/30",
};

export const CONTROL_STATUS: Record<ControlStatus, { label: string; cls: string; hex: string }> = {
  potentially_non_compliant: {
    label: "Potential gap",
    cls: "bg-red-100 text-red-800 ring-red-600/20 dark:bg-red-950/60 dark:text-red-300 dark:ring-red-500/30",
    hex: "#dc2626",
  },
  evidence_of_implementation: {
    label: "Evidence of implementation",
    cls: "bg-emerald-100 text-emerald-800 ring-emerald-600/20 dark:bg-emerald-950/60 dark:text-emerald-300 dark:ring-emerald-500/30",
    hex: "#059669",
  },
  requires_human_verification: {
    label: "Needs human verification",
    cls: "bg-amber-100 text-amber-800 ring-amber-600/20 dark:bg-amber-950/50 dark:text-amber-300 dark:ring-amber-500/30",
    hex: "#d97706",
  },
  not_assessable: {
    label: "Not assessable from code",
    cls: "bg-slate-100 text-slate-700 ring-slate-500/20 dark:bg-slate-800 dark:text-slate-300 dark:ring-slate-500/30",
    hex: "#94a3b8",
  },
};

export const AUDIT_STATUS: Record<string, { label: string; cls: string }> = {
  queued: { label: "Queued", cls: "bg-slate-100 text-slate-700 ring-slate-500/20 dark:bg-slate-800 dark:text-slate-300" },
  running: { label: "Running", cls: "bg-violet-100 text-violet-800 ring-violet-600/20 dark:bg-violet-950/60 dark:text-violet-300" },
  completed: { label: "Completed", cls: "bg-emerald-100 text-emerald-800 ring-emerald-600/20 dark:bg-emerald-950/60 dark:text-emerald-300" },
  completed_with_errors: { label: "Completed with errors", cls: "bg-amber-100 text-amber-800 ring-amber-600/20 dark:bg-amber-950/50 dark:text-amber-300" },
  failed: { label: "Failed", cls: "bg-red-100 text-red-800 ring-red-600/20 dark:bg-red-950/60 dark:text-red-300" },
  cancelled: { label: "Cancelled", cls: "bg-slate-100 text-slate-600 ring-slate-500/20 dark:bg-slate-800 dark:text-slate-400" },
  pending: { label: "Pending", cls: "bg-slate-100 text-slate-600 ring-slate-500/20 dark:bg-slate-800 dark:text-slate-400" },
  skipped: { label: "Skipped", cls: "bg-slate-100 text-slate-600 ring-slate-500/20 dark:bg-slate-800 dark:text-slate-400" },
};

export const TRIAGE: Record<string, string> = {
  open: "Open",
  acknowledged: "Acknowledged",
  in_progress: "In progress",
  resolved: "Resolved",
  false_positive: "False positive",
  accepted_risk: "Accepted risk",
  suppressed: "Suppressed",
};

export const FRAMEWORK_NAMES: Record<string, string> = { soc2: "SOC 2", hipaa: "HIPAA", iso27001: "ISO 27001" };

export const TERMINAL = new Set(["completed", "completed_with_errors", "failed", "cancelled"]);

export function fmtDate(s: string | null | undefined, withTime = true): string {
  if (!s) return "—";
  const d = new Date(s);
  return withTime
    ? d.toLocaleString(undefined, { year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" })
    : d.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

export function fmtRelative(s: string | null | undefined): string {
  if (!s) return "—";
  const diff = (Date.now() - new Date(s).getTime()) / 1000;
  if (diff < 60) return "just now";
  if (diff < 3600) return `${Math.floor(diff / 60)} min ago`;
  if (diff < 86400) return `${Math.floor(diff / 3600)} h ago`;
  if (diff < 86400 * 30) return `${Math.floor(diff / 86400)} d ago`;
  return fmtDate(s, false);
}

export function fmtDuration(ms: number | null | undefined): string {
  if (ms == null) return "—";
  if (ms < 1000) return `${ms} ms`;
  const s = ms / 1000;
  if (s < 60) return `${s.toFixed(1)} s`;
  return `${Math.floor(s / 60)} min ${Math.round(s % 60)} s`;
}

export function fmtBytes(n: number | null | undefined): string {
  if (n == null) return "—";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

export const shortSha = (s: string | null | undefined) => (s ? s.slice(0, 10) : "—");

export function newIdempotencyKey(): string {
  return typeof crypto !== "undefined" && "randomUUID" in crypto ? crypto.randomUUID() : `${Date.now()}-${Math.random().toString(36).slice(2)}`;
}
