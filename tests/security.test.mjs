import assert from "node:assert/strict";
import test from "node:test";
import {
  escapeCsvFormula,
  parseSocAnalyzerReport,
  validateCreateIncident,
  validatePatchIncident,
} from "../src/lib/security-core.mjs";

test("escapeCsvFormula neutralizes spreadsheet formula injection prefixes", () => {
  assert.equal(escapeCsvFormula("=CMD|'/C calc'!A0"), "'=CMD|'/C calc'!A0");
  assert.equal(escapeCsvFormula("+1+1"), "'+1+1");
  assert.equal(escapeCsvFormula("-2+3"), "'-2+3");
  assert.equal(escapeCsvFormula("@SUM(A1:A2)"), "'@SUM(A1:A2)");
  assert.equal(escapeCsvFormula('hello, "world"'), '"hello, ""world"""');
});

test("validateCreateIncident enforces schema bounds and MITRE format", () => {
  const bad = validateCreateIncident({
    title: "ab",
    asset: "host-1",
    severity: "HIGH",
  });
  assert.equal(bad.ok, false);

  const badMitre = validateCreateIncident({
    title: "SQL Injection probe",
    asset: "web-01",
    severity: "HIGH",
    mitreTechnique: "INVALID",
  });
  assert.equal(badMitre.ok, false);

  const good = validateCreateIncident({
    title: "SSH brute-force burst",
    asset: "edge-gw",
    severity: "high",
    mitreTechnique: "t1110",
    owner: "Abhinav Kumar",
  });
  assert.equal(good.ok, true);
  if (good.ok) {
    assert.equal(good.data.severity, "HIGH");
    assert.equal(good.data.mitreTechnique, "T1110");
    assert.equal(good.data.cvssScore, 7.8);
  }
});

test("validatePatchIncident validates workflow transitions", () => {
  const bad = validatePatchIncident({ status: "BOGUS" });
  assert.equal(bad.ok, false);

  const good = validatePatchIncident({ status: "patched", remediation: "Applied patch" });
  assert.equal(good.ok, true);
  if (good.ok) {
    assert.equal(good.data.status, "PATCHED");
  }
});

test("parseSocAnalyzerReport maps soc-log-analyzer JSON into triage records", () => {
  const parsed = parseSocAnalyzerReport({
    log_path: "samples/auth_sample.log",
    log_type: "auth",
    findings: [
      {
        rule_id: "AUTH-002",
        title: "Successful Login Following Brute-Force Burst",
        severity: "CRITICAL",
        mitre_technique: "T1078",
        source: "185.220.101.45",
        summary: "Authenticated as deploy after failed attempts.",
      },
    ],
  });
  assert.equal(parsed.ok, true);
  if (parsed.ok) {
    assert.equal(parsed.items.length, 1);
    assert.equal(parsed.items[0].severity, "CRITICAL");
    assert.equal(parsed.items[0].mitreTechnique, "T1078");
  }
});
