export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type AuditStatus = "queued" | "running" | "completed" | "completed_with_errors" | "failed" | "cancelled";
export type ControlStatus = "potentially_non_compliant" | "evidence_of_implementation" | "requires_human_verification" | "not_assessable";

export interface Page<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
}

export interface Me {
  user: { id: string; email: string; full_name: string; created_at: string };
  organization: { id: string; name: string };
  role: "owner" | "admin" | "member" | "viewer";
  github_connected: boolean;
  github_oauth_available: boolean;
}

export interface Snapshot {
  id: string;
  commit_sha: string | null;
  branch: string | null;
  tree_hash: string | null;
  file_count: number;
  total_bytes: number;
  languages: Record<string, number>;
  status: string;
  indexed: boolean;
  embedding_model: string | null;
  created_at: string;
}

export interface Repository {
  id: string;
  name: string;
  source_type: "zip" | "git" | "github";
  source_url: string | null;
  default_branch: string | null;
  description: string;
  is_demo: boolean;
  created_at: string;
  updated_at: string;
  latest_snapshot: Snapshot | null;
  audit_count: number;
  last_audit: { id: string; status: string; created_at: string; summary: AuditSummary | null; frameworks: string[] } | null;
}

export interface AuditSummary {
  total_findings?: number;
  by_severity?: Partial<Record<Severity, number>>;
  [k: string]: unknown;
}

export interface Audit {
  id: string;
  repository_id: string;
  repository_name: string | null;
  snapshot_id: string | null;
  frameworks: string[];
  branch: string | null;
  status: AuditStatus;
  progress: number;
  analysis_mode: string;
  llm_mode_used: string | null;
  commit_sha: string | null;
  error: string | null;
  summary: AuditSummary | null;
  cancel_requested: boolean;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface Stage {
  name: string;
  label: string;
  position: number;
  status: string;
  attempts: number;
  started_at: string | null;
  finished_at: string | null;
  duration_ms: number | null;
  error: string | null;
  detail: Record<string, unknown> | null;
}

export interface ScannerRun {
  scanner: string;
  status: string;
  version: string | null;
  issue_count: number;
  duration_ms: number | null;
  error: string | null;
}

export interface AuditDetail extends Audit {
  stages: Stage[];
  scanners: ScannerRun[];
}

export interface Progress {
  id: string;
  status: AuditStatus;
  progress: number;
  cancel_requested: boolean;
  stages: Stage[];
}

export interface FindingControlRef {
  control_id: string;
  framework: string;
  ref: string;
  title: string;
}

export interface Finding {
  id: string;
  audit_id: string;
  display_id: string;
  fingerprint: string;
  origin: "deterministic" | "llm";
  source: string;
  sources: string[];
  rule_id: string;
  title: string;
  description: string;
  severity: Severity;
  confidence: "high" | "medium" | "low";
  status: string;
  validation_status: string;
  triage_status: string;
  file_path: string | null;
  start_line: number | null;
  end_line: number | null;
  evidence_snippet: string | null;
  snippet_start_line: number | null;
  reasoning: string;
  impact: string;
  remediation: string;
  cwe: string | null;
  tags: string[];
  references: string[];
  suppressed: boolean;
  suppression_reason: string | null;
  requires_human_review: boolean;
  priority_score: number;
  priority_tier: string;
  extra: Record<string, unknown>;
  created_at: string;
  controls: FindingControlRef[];
}

export interface FindingDetail extends Finding {
  control_details: {
    control_id: string;
    framework: string;
    ref: string;
    title: string;
    description: string;
    category: string;
    assessability: string;
    limitations: string;
  }[];
  audit: { id: string; repository_id: string; repository_name: string; commit_sha: string | null; frameworks: string[] };
}

export interface HistoryEntry {
  id: string;
  old_status: string;
  new_status: string;
  note: string;
  user_id: string | null;
  created_at: string;
}

export interface EvidenceItem {
  rule_id?: string;
  title?: string;
  file_path?: string;
  start_line?: number;
  [k: string]: unknown;
}

export interface ControlAssessment {
  control_id: string;
  framework: string;
  ref: string;
  title: string;
  category: string;
  assessability: string;
  status: ControlStatus;
  rationale: string;
  assessed_by: string;
  confidence: string;
  llm_validation: Record<string, unknown> | null;
  finding_ids: string[];
  evidence: EvidenceItem[];
  retrieved_context: { path?: string; start_line?: number; end_line?: number; [k: string]: unknown }[];
  limitations?: string;
}

export interface FrameworkCoverage {
  total_controls: number;
  automatic: number;
  partial: number;
  requires_human_evidence: number;
  not_assessable: number;
  potentially_non_compliant: number;
  evidence_of_implementation: number;
  requires_human_verification: number;
  status_not_assessable: number;
  controls_with_repository_evidence: number;
  automated_coverage_pct: number;
  evidence_coverage_pct: number;
  definitions: Record<string, string>;
}

export interface ReportFramework {
  id: string;
  name: string;
  full_name: string;
  version: string;
  source_url: string;
  attribution: string;
  disclaimer: string;
  control_count: number;
  controls_assessed: number;
  controls_with_findings: number;
  controls_requiring_human_verification: number;
  controls_not_assessable: number;
  coverage: FrameworkCoverage;
}

export interface PlanItem {
  id: string;
  title: string;
  severity: Severity;
  confidence: string;
  file_path: string | null;
  start_line: number | null;
  priority_score: number;
  remediation: string;
}

export interface ReportFinding {
  id: string;
  fingerprint: string;
  title: string;
  severity: Severity;
  file_path: string | null;
  start_line: number | null;
  rule_id: string;
  triage_status: string;
  suppressed?: boolean;
  [k: string]: unknown;
}

export interface Report {
  schema_version: string;
  generated_at: string;
  tool: { name: string; version: string };
  disclaimer: string;
  audit: { id: string; analysis_mode: string; status: string; llm: Record<string, number | string>; stages: Record<string, string> };
  repository: Record<string, unknown> & { languages?: Record<string, number>; file_count?: number; dependency_summary?: Record<string, unknown> };
  executive_summary: {
    repository: string;
    commit_sha: string | null;
    branch: string | null;
    frameworks: string[];
    audit_timestamp: string;
    total_findings: number;
    by_severity: Record<Severity, number>;
    suppressed_or_rejected: number;
    llm_findings_verified: number;
    requires_human_review: number;
    assessment_limitations: string[];
    [k: string]: unknown;
  };
  frameworks: ReportFramework[];
  control_assessments: ControlAssessment[];
  findings: ReportFinding[];
  remediation_plan: { model: { description: string; tiers: Record<string, string> }; tiers: Record<string, PlanItem[]> };
  scanners: ScannerRun[];
  security_events: { type: string; file_path?: string; start_line?: number; end_line?: number; [k: string]: unknown }[];
  validation: Record<string, number>;
  policy?: Record<string, string>;
  triage_summary?: Record<string, number>;
}

export interface Comparison {
  base: { audit_id: string; commit_sha: string | null; generated_at: string };
  head: { audit_id: string; commit_sha: string | null; generated_at: string };
  new_findings: { id: string; title: string; severity: Severity; file_path: string | null; start_line: number | null; rule_id: string }[];
  resolved_findings: { id: string; title: string; severity: Severity; file_path: string | null; start_line: number | null; rule_id: string }[];
  persisting_count: number;
  severity_delta: Record<Severity, number>;
  control_status_changes: { control_id: string; ref: string; framework: string; from: string; to: string }[];
}

export interface Dashboard {
  repositories: number;
  audits: number;
  active_audits: number;
  findings_by_severity: Record<Severity, number>;
  critical_findings: number;
  high_findings: number;
  framework_coverage: {
    framework: string;
    name: string;
    statuses: Partial<Record<ControlStatus, number>>;
    control_assessments: number;
    controls_in_framework: number;
    evidence_coverage_pct: number;
  }[];
  coverage_definition: string;
  recent_audits: { id: string; repository_id: string; repository_name: string; status: AuditStatus; progress: number; frameworks: string[]; created_at: string; summary: AuditSummary | null }[];
  trend: { id: string; repository_name: string; created_at: string; by_severity: Partial<Record<Severity, number>> }[];
}

export interface SystemStatus {
  version: string;
  environment: string;
  database: { status: string; latency_ms?: number; pgvector?: string; error?: string };
  redis: { status: string; error?: string };
  queue?: { pending_jobs: number };
  workers: { status: string; count?: number; error?: string };
  scanners: Record<string, boolean>;
  llm: { provider: string; configured: boolean; model: string | null; embedding_model: string; mode: string };
  osv: { enabled: boolean };
  github_oauth: { configured: boolean };
  demo_mode: boolean;
}

export interface FrameworkInfo {
  id: string;
  name: string;
  full_name: string;
  version: string;
  source_url: string;
  attribution: string;
  disclaimer: string;
  assessability: Record<string, number>;
  control_count: number;
}

export interface FrameworkControl {
  id: string;
  ref: string;
  title: string;
  description: string;
  category: string;
  objective: string;
  assessability: string;
  evidence_tags: string[];
  detection_strategy: string;
  file_types: string[];
  remediation: string;
  limitations: string;
}

export interface Rule {
  id: string;
  title: string;
  description: string;
  severity: Severity;
  confidence: string;
  tags: string[];
  cwe: string | null;
  remediation: string;
  false_positive_notes: string;
}

export interface RepoFiles {
  snapshot: Snapshot | null;
  files: { path: string; language: string | null; size_bytes: number; line_count: number | null; excluded_reason: string | null; sensitive: boolean; indexed: boolean }[];
}

export interface Member {
  user_id: string;
  email: string;
  full_name: string;
  role: string;
  since: string;
}

export interface AuditLogEntry {
  id: string;
  action: string;
  user_id: string | null;
  target_type: string | null;
  target_id: string | null;
  ip: string | null;
  detail: Record<string, unknown> | null;
  created_at: string;
}

export interface GitHubStatus {
  configured: boolean;
  connected: boolean;
  login: string | null;
  scopes: string | null;
}

export interface GitHubRepo {
  full_name: string;
  private: boolean;
  default_branch: string;
  html_url: string;
  clone_url: string;
  updated_at: string;
}
