export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

export type TriageStatus = "OPEN" | "IN_REVIEW" | "PATCHED" | "VERIFIED";

export type AuditEntry = {
  at: string;
  actor: string;
  action: string;
};

export type Incident = {
  id: string;
  title: string;
  asset: string;
  source: string;
  severity: Severity;
  cvssScore: number;
  status: TriageStatus;
  mitreTechnique: string;
  owner: string;
  summary: string;
  remediation: string;
  createdAt: string;
  updatedAt: string;
  audit: AuditEntry[];
};

export const SEVERITY_WEIGHT: Record<Severity, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
};

export const VALID_SEVERITIES: readonly Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
export const VALID_STATUSES: readonly TriageStatus[] = ["OPEN", "IN_REVIEW", "PATCHED", "VERIFIED"];
