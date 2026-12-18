/**
 * API client. Authentication uses the httpOnly session cookie set by the backend; the custom CSRF header is sent on
 * every request (the backend requires it for cookie-authenticated state-changing calls). No token is kept in JS storage.
 */
import type {
  Audit, AuditDetail, Comparison, ControlAssessment, Dashboard, Finding, FindingDetail, FrameworkInfo, FrameworkControl,
  HistoryEntry, Me, Page, Progress, Repository, Report, Snapshot, SystemStatus, RepoFiles, AuditLogEntry, Member, GitHubStatus,
  GitHubRepo, Rule,
} from "./types";

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

function detailMessage(body: unknown, status: number): string {
  if (body && typeof body === "object" && "detail" in body) {
    const d = (body as { detail: unknown }).detail;
    if (typeof d === "string") return d;
    if (Array.isArray(d)) {
      return d
        .map((e) => {
          const loc = Array.isArray(e?.loc) ? e.loc.filter((x: unknown) => x !== "body").join(".") : "";
          return loc ? `${loc}: ${e?.msg ?? "invalid"}` : (e?.msg ?? "invalid input");
        })
        .join("; ");
    }
  }
  return status >= 500 ? "The server encountered an error. Please try again." : `Request failed (${status})`;
}

let onUnauthorized: (() => void) | null = null;
export function setUnauthorizedHandler(fn: () => void) {
  onUnauthorized = fn;
}

export async function request<T>(path: string, init: RequestInit & { json?: unknown } = {}): Promise<T> {
  const headers = new Headers(init.headers);
  headers.set("X-AutoAudit-CSRF", "1");
  let body = init.body;
  if (init.json !== undefined) {
    headers.set("Content-Type", "application/json");
    body = JSON.stringify(init.json);
  }
  let res: Response;
  try {
    res = await fetch(path, { ...init, body, headers, credentials: "same-origin" });
  } catch {
    throw new ApiError(0, "Cannot reach the AutoAudit API. Check that the backend is running.");
  }
  if (res.status === 204) return undefined as T;
  const ct = res.headers.get("content-type") ?? "";
  const data = ct.includes("application/json") ? await res.json().catch(() => null) : await res.text();
  if (!res.ok) {
    if (res.status === 401 && !path.startsWith("/api/auth/")) onUnauthorized?.();
    throw new ApiError(res.status, detailMessage(data, res.status));
  }
  return data as T;
}

const qs = (params: Record<string, unknown>) => {
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === "") continue;
    if (Array.isArray(v)) v.forEach((x) => sp.append(k, String(x)));
    else sp.set(k, String(v));
  }
  const s = sp.toString();
  return s ? `?${s}` : "";
};

export interface FindingFilters {
  page?: number;
  page_size?: number;
  severity?: string[];
  framework?: string;
  control_id?: string;
  triage_status?: string;
  origin?: string;
  q?: string;
  include_suppressed?: boolean;
  sort?: "severity" | "priority" | "file";
}

export const api = {
  // auth
  me: () => request<Me>("/api/auth/me"),
  login: (email: string, password: string) => request("/api/auth/login", { method: "POST", json: { email, password } }),
  register: (b: { email: string; password: string; full_name: string; organization: string }) =>
    request("/api/auth/register", { method: "POST", json: b }),
  logout: () => request<void>("/api/auth/logout", { method: "POST" }),

  // system
  dashboard: () => request<Dashboard>("/api/dashboard"),
  systemStatus: () => request<SystemStatus>("/api/system/status"),
  frameworks: () => request<FrameworkInfo[]>("/api/frameworks"),
  frameworkControls: (id: string) => request<FrameworkControl[]>(`/api/frameworks/${id}/controls`),
  rules: () => request<Rule[]>("/api/rules"),

  // repositories
  repositories: (q?: string) => request<Page<Repository>>(`/api/repositories${qs({ q, page_size: 100 })}`),
  repository: (id: string) => request<Repository>(`/api/repositories/${id}`),
  snapshots: (id: string) => request<Snapshot[]>(`/api/repositories/${id}/snapshots`),
  branches: (id: string) => request<{ branches: string[]; default?: string }>(`/api/repositories/${id}/branches`),
  files: (id: string) => request<RepoFiles>(`/api/repositories/${id}/files`),
  uploadRepository: (file: File, name: string, description: string) => {
    const fd = new FormData();
    fd.append("file", file);
    fd.append("name", name);
    fd.append("description", description);
    return request<Repository>("/api/repositories/upload", { method: "POST", body: fd });
  },
  uploadSnapshot: (id: string, file: File) => {
    const fd = new FormData();
    fd.append("file", file);
    return request<Snapshot>(`/api/repositories/${id}/snapshots`, { method: "POST", body: fd });
  },
  connectRepository: (b: { url: string; branch?: string; name?: string; description?: string; source: "git" | "github" }) =>
    request<Repository>("/api/repositories/connect", { method: "POST", json: b }),
  deleteRepository: (id: string) => request<void>(`/api/repositories/${id}`, { method: "DELETE" }),

  // audits
  createAudit: (b: { repository_id: string; frameworks: string[]; branch?: string; analysis_mode: "auto" | "deterministic" }, key: string) =>
    request<Audit>("/api/audits", { method: "POST", json: b, headers: { "Idempotency-Key": key } }),
  audits: (p: { repository_id?: string; status?: string; page?: number; page_size?: number } = {}) =>
    request<Page<Audit>>(`/api/audits${qs({ page_size: 50, ...p })}`),
  audit: (id: string) => request<AuditDetail>(`/api/audits/${id}`),
  progress: (id: string) => request<Progress>(`/api/audits/${id}/progress`),
  cancelAudit: (id: string) => request<Audit>(`/api/audits/${id}/cancel`, { method: "POST" }),
  findings: (id: string, f: FindingFilters) => request<Page<Finding>>(`/api/audits/${id}/findings${qs({ ...f })}`),
  finding: (id: string) => request<FindingDetail>(`/api/findings/${id}`),
  setTriage: (id: string, triage_status: string, note: string) =>
    request<Finding>(`/api/findings/${id}/status`, { method: "PATCH", json: { triage_status, note } }),
  findingHistory: (id: string) => request<HistoryEntry[]>(`/api/findings/${id}/history`),
  controls: (id: string, framework?: string) => request<ControlAssessment[]>(`/api/audits/${id}/controls${qs({ framework })}`),
  report: (id: string) => request<Report>(`/api/audits/${id}/report`),
  compare: (id: string, base?: string) => request<Comparison>(`/api/audits/${id}/compare${qs({ base })}`),

  // github & org
  githubStatus: () => request<GitHubStatus>("/api/github/status"),
  githubLogin: () => request<{ authorize_url: string }>("/api/github/login"),
  githubRepos: () => request<GitHubRepo[]>("/api/github/repos"),
  githubDisconnect: () => request<void>("/api/github/connection", { method: "DELETE" }),
  members: () => request<Member[]>("/api/org/members"),
  addMember: (email: string, role: string) => request("/api/org/members", { method: "POST", json: { email, role } }),
  auditLog: () => request<AuditLogEntry[]>("/api/org/audit-log"),
};

export const exportUrl = (auditId: string, fmt: "pdf" | "json" | "html") => `/api/audits/${auditId}/report/${fmt}`;
