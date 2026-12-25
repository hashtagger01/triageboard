import { constants, accessSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import type { Incident, Severity, TriageStatus } from "./types";

function getStorePath(): string {
  if (process.env.TRIAGEBOARD_STORE_PATH) {
    return process.env.TRIAGEBOARD_STORE_PATH;
  }
  if (process.env.VERCEL || process.env.AWS_LAMBDA_FUNCTION_NAME) {
    return path.join(os.tmpdir(), "triageboard-incidents.json");
  }
  const projectData = path.join(process.cwd(), "data", "incidents.json");
  const dataDir = path.dirname(projectData);
  try {
    mkdirSync(dataDir, { recursive: true });
    accessSync(dataDir, constants.W_OK);
    return projectData;
  } catch {
    return path.join(os.tmpdir(), "triageboard-incidents.json");
  }
}

const SEED_INCIDENTS: Incident[] = [
  {
    id: "INC-101",
    title: "Unprivileged /etc/shadow openat attempt",
    asset: "arxos-node-01",
    source: "ebpf-monitor.log",
    severity: "CRITICAL",
    cvssScore: 9.3,
    status: "IN_REVIEW",
    mitreTechnique: "T1003",
    owner: "Abhinav Kumar",
    summary:
      "ArxOS eBPF syscall monitor flagged PID 1841 (UID 1000, comm=payload.bin) calling openat on /etc/shadow.",
    remediation:
      "Killed process, isolated /tmp staging artifact, and verified /etc/shadow mode 640 via security_audit.sh.",
    createdAt: "2026-12-24T09:15:00Z",
    updatedAt: "2026-12-25T07:30:00Z",
    audit: [
      { at: "2026-12-24T09:15:00Z", actor: "soc-log-analyzer", action: "Created CRITICAL finding EBPF-001" },
      { at: "2026-12-25T07:30:00Z", actor: "Abhinav Kumar", action: "Moved status OPEN -> IN_REVIEW" },
    ],
  },
  {
    id: "INC-102",
    title: "SSH brute-force burst followed by accepted login",
    asset: "edge-gw",
    source: "auth.log",
    severity: "CRITICAL",
    cvssScore: 9.6,
    status: "OPEN",
    mitreTechnique: "T1078",
    owner: "SOC Queue",
    summary:
      "Source IP 185.220.101.45 triggered 5 failed SSH logins within 120s before authenticating as 'deploy'.",
    remediation: "Rotate deploy credentials, block 185.220.101.45 at perimeter, and enforce key-only SSH.",
    createdAt: "2026-12-25T09:10:25Z",
    updatedAt: "2026-12-25T09:12:00Z",
    audit: [
      { at: "2026-12-25T09:12:00Z", actor: "soc-log-analyzer", action: "Imported AUTH-002 (T1078)" },
    ],
  },
  {
    id: "INC-103",
    title: "CSP nonce upgrade for inline theme init script",
    asset: "abhinav-cyber-portfolio",
    source: "AppSec Audit",
    severity: "MEDIUM",
    cvssScore: 4.8,
    status: "OPEN",
    mitreTechnique: "T1059",
    owner: "Abhinav Kumar",
    summary:
      "script-src currently permits 'unsafe-inline' for the pre-paint theme preference script.",
    remediation: "Replace 'unsafe-inline' with a SHA-256 script hash or per-request CSP nonce.",
    createdAt: "2026-12-22T14:00:00Z",
    updatedAt: "2026-12-23T11:20:00Z",
    audit: [
      { at: "2026-12-22T14:00:00Z", actor: "Abhinav Kumar", action: "Logged AppSec hardening backlog item" },
    ],
  },
  {
    id: "INC-104",
    title: "URL-encoded SQLi & path traversal probes blocked",
    asset: "api-gateway",
    source: "nginx-access.log",
    severity: "HIGH",
    cvssScore: 7.5,
    status: "PATCHED",
    mitreTechnique: "T1190",
    owner: "Abhinav Kumar",
    summary:
      "198.51.100.42 issued UNION SELECT and ../../etc/passwd requests with sqlmap/1.8 user-agent.",
    remediation:
      "Verified parameterized queries and path normalization reject probes with HTTP 400/403/404; added WAF rate rule.",
    createdAt: "2026-12-21T16:40:00Z",
    updatedAt: "2026-12-24T10:05:00Z",
    audit: [
      { at: "2026-12-21T16:40:00Z", actor: "soc-log-analyzer", action: "Imported WEB-001 / WEB-003" },
      { at: "2026-12-24T10:05:00Z", actor: "Abhinav Kumar", action: "Marked PATCHED after verification" },
    ],
  },
  {
    id: "INC-105",
    title: "Missing strict URL protocol check on outbound links",
    asset: "portfolio-frontend",
    source: "Code Review",
    severity: "LOW",
    cvssScore: 3.1,
    status: "VERIFIED",
    mitreTechnique: "T1204",
    owner: "Abhinav Kumar",
    summary: "All external href attributes routed through allowlist protocol validation (http, https, mailto).",
    remediation: "Centralized sanitizeHref helper and confirmed javascript: URIs return empty string.",
    createdAt: "2026-12-18T12:00:00Z",
    updatedAt: "2026-12-20T18:00:00Z",
    audit: [
      { at: "2026-12-18T12:00:00Z", actor: "Abhinav Kumar", action: "Opened review item" },
      { at: "2026-12-20T18:00:00Z", actor: "Abhinav Kumar", action: "Verified fix across modals and links" },
    ],
  },
];

export function readIncidents(): Incident[] {
  const filePath = getStorePath();
  try {
    const raw = readFileSync(/*turbopackIgnore: true*/ filePath, "utf-8");
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed)) return parsed as Incident[];
  } catch {
    // Initialize with realistic seeded triage data on first run
  }
  writeIncidents(SEED_INCIDENTS);
  return [...SEED_INCIDENTS];
}

export function writeIncidents(items: Incident[]): void {
  const filePath = getStorePath();
  mkdirSync(/*turbopackIgnore: true*/ path.dirname(filePath), { recursive: true });
  writeFileSync(/*turbopackIgnore: true*/ filePath, JSON.stringify(items, null, 2), "utf-8");
}

export function nextIncidentId(items: Incident[]): string {
  let maxNum = 100;
  for (const item of items) {
    const match = /^INC-(\d+)$/.exec(item.id);
    if (match) {
      maxNum = Math.max(maxNum, Number.parseInt(match[1], 10));
    }
  }
  return `INC-${maxNum + 1}`;
}

export type NewIncidentInput = {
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
