const SEVERITIES = new Set(["CRITICAL", "HIGH", "MEDIUM", "LOW"]);
const STATUSES = new Set(["OPEN", "IN_REVIEW", "PATCHED", "VERIFIED"]);
const MITRE_RE = /^T\d{4}(?:\.\d{3})?$/;

const DEFAULT_CVSS = {
  CRITICAL: 9.4,
  HIGH: 7.8,
  MEDIUM: 5.3,
  LOW: 2.9,
};

/**
 * Neutralize spreadsheet formula injection (=, +, -, @, tab, CR) when exporting CSV cells.
 */
export function escapeCsvFormula(value) {
  const str = String(value ?? "").replace(/\r?\n/g, " ");
  const neutralized = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
  if (/[",]/.test(neutralized)) {
    return `"${neutralized.replace(/"/g, '""')}"`;
  }
  return neutralized;
}

export function cleanText(value, maxLen = 400) {
  return String(value ?? "")
    .replace(/[\u0000-\u001f\u007f]/g, " ")
    .trim()
    .slice(0, maxLen);
}

export function validateCreateIncident(raw) {
  if (!raw || typeof raw !== "object") {
    return { ok: false, error: "Request body must be a JSON object." };
  }

  const title = cleanText(raw.title, 160);
  const asset = cleanText(raw.asset, 120);
  const source = cleanText(raw.source || "manual", 80);
  const severity = String(raw.severity || "").toUpperCase();
  const status = String(raw.status || "OPEN").toUpperCase();
  const mitre = cleanText(raw.mitreTechnique || "T1190", 20).toUpperCase();
  const owner = cleanText(raw.owner || "Unassigned", 80);
  const summary = cleanText(raw.summary, 1000);
  const remediation = cleanText(raw.remediation, 1000);

  if (title.length < 3) return { ok: false, error: "Title must be at least 3 characters." };
  if (asset.length < 2) return { ok: false, error: "Target asset is required." };
  if (!SEVERITIES.has(severity)) return { ok: false, error: "Invalid severity value." };
  if (!STATUSES.has(status)) return { ok: false, error: "Invalid triage status." };
  if (mitre && !MITRE_RE.test(mitre)) return { ok: false, error: "MITRE ID must match T####." };

  const parsedCvss = Number(raw.cvssScore);
  const cvssScore =
    Number.isFinite(parsedCvss) && parsedCvss >= 0 && parsedCvss <= 10
      ? Math.round(parsedCvss * 10) / 10
      : DEFAULT_CVSS[severity];

  return {
    ok: true,
    data: {
      title,
      asset,
      source,
      severity,
      cvssScore,
      status,
      mitreTechnique: mitre || "T1190",
      owner,
      summary: summary || "Investigating security alert.",
      remediation: remediation || "Pending triage analysis.",
    },
  };
}

export function validatePatchIncident(raw) {
  if (!raw || typeof raw !== "object") {
    return { ok: false, error: "Request body must be a JSON object." };
  }

  const update = {};
  if (raw.status !== undefined) {
    const status = String(raw.status).toUpperCase();
    if (!STATUSES.has(status)) return { ok: false, error: "Invalid triage status." };
    update.status = status;
  }
  if (raw.severity !== undefined) {
    const severity = String(raw.severity).toUpperCase();
    if (!SEVERITIES.has(severity)) return { ok: false, error: "Invalid severity value." };
    update.severity = severity;
  }
  if (raw.owner !== undefined) {
    update.owner = cleanText(raw.owner, 80) || "Unassigned";
  }
  if (raw.remediation !== undefined) {
    update.remediation = cleanText(raw.remediation, 1000);
  }
  if (Object.keys(update).length === 0) {
    return { ok: false, error: "No valid fields provided for update." };
  }
  return { ok: true, data: update };
}

/**
 * Convert JSON report output from soc-log-analyzer into normalized Incident drafts.
 */
export function parseSocAnalyzerReport(rawReport) {
  if (!rawReport || typeof rawReport !== "object" || !Array.isArray(rawReport.findings)) {
    return { ok: false, error: "Expected JSON with a findings array from soc-log-analyzer." };
  }

  const asset = cleanText(rawReport.log_path || "imported-log", 120);
  const logType = cleanText(rawReport.log_type || "log", 32);
  const items = [];

  for (const f of rawReport.findings.slice(0, 50)) {
    const sev = String(f.severity || "MEDIUM").toUpperCase();
    const safeSev = SEVERITIES.has(sev) ? sev : "MEDIUM";
    const mitre = MITRE_RE.test(String(f.mitre_technique || "").toUpperCase())
      ? String(f.mitre_technique).toUpperCase()
      : "T1190";
    items.push({
      title: cleanText(f.title || f.rule_id || "Imported finding", 160),
      asset,
      source: `soc-log-analyzer (${logType})`,
      severity: safeSev,
      cvssScore: DEFAULT_CVSS[safeSev],
      status: "OPEN",
      mitreTechnique: mitre,
      owner: cleanText(f.source || "SOC Queue", 80),
      summary: cleanText(f.summary || "Imported finding from log triage.", 1000),
      remediation: "Review IOCs, contain affected host/account, and record verification evidence.",
    });
  }

  return { ok: true, items };
}
