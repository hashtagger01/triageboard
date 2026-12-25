import type { Incident, Severity, TriageStatus } from "./types";
import {
  cleanText,
  escapeCsvFormula,
  parseSocAnalyzerReport,
  validateCreateIncident,
  validatePatchIncident,
} from "./security-core.mjs";

export { cleanText, escapeCsvFormula };

type CreateDraft = {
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
};

type PatchDraft = {
  status?: TriageStatus;
  severity?: Severity;
  owner?: string;
  remediation?: string;
};

export function validateCreate(
  raw: unknown,
): { ok: true; data: CreateDraft } | { ok: false; error: string } {
  return validateCreateIncident(raw) as
    | { ok: true; data: CreateDraft }
    | { ok: false; error: string };
}

export function validatePatch(
  raw: unknown,
): { ok: true; data: PatchDraft } | { ok: false; error: string } {
  return validatePatchIncident(raw) as
    | { ok: true; data: PatchDraft }
    | { ok: false; error: string };
}

export function parseSocReport(
  raw: unknown,
): { ok: true; items: CreateDraft[] } | { ok: false; error: string } {
  return parseSocAnalyzerReport(raw) as
    | { ok: true; items: CreateDraft[] }
    | { ok: false; error: string };
}

export function buildSafeCsv(incidents: Incident[]): string {
  const headers = [
    "ID",
    "Title",
    "Asset",
    "Severity",
    "CVSS",
    "Status",
    "MITRE",
    "Owner",
    "Source",
    "Updated",
  ];
  const rows = incidents.map((i) =>
    [
      i.id,
      i.title,
      i.asset,
      i.severity,
      i.cvssScore,
      i.status,
      i.mitreTechnique,
      i.owner,
      i.source,
      i.updatedAt,
    ]
      .map(escapeCsvFormula)
      .join(","),
  );
  return [headers.join(","), ...rows].join("\n");
}
