"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { buildSafeCsv } from "@/lib/security";
import {
  SEVERITY_WEIGHT,
  VALID_SEVERITIES,
  VALID_STATUSES,
  type Incident,
  type Severity,
  type TriageStatus,
} from "@/lib/types";

interface TriageDashboardProps {
  initialIncidents: Incident[];
}

const SEVERITY_BADGE: Record<Severity, string> = {
  CRITICAL: "border-red-500/40 bg-red-500/10 text-red-400",
  HIGH: "border-orange-500/40 bg-orange-500/10 text-orange-300",
  MEDIUM: "border-amber-400/40 bg-amber-400/10 text-amber-300",
  LOW: "border-emerald-400/40 bg-emerald-400/10 text-emerald-300",
};

const STATUS_BADGE: Record<TriageStatus, string> = {
  OPEN: "border-sky-400/40 text-sky-300",
  IN_REVIEW: "border-amber-400/40 text-amber-300",
  PATCHED: "border-emerald-400/40 text-emerald-300",
  VERIFIED: "border-slate-500/50 text-slate-300",
};

function attachBackdropClose(dialog: HTMLDialogElement | null, onClose: () => void) {
  if (!dialog) return () => {};
  let pressedOutside = false;
  const outside = (e: PointerEvent) => {
    const r = dialog.getBoundingClientRect();
    return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
  };
  const down = (e: PointerEvent) => {
    pressedOutside = outside(e);
  };
  const up = (e: PointerEvent) => {
    if (pressedOutside && outside(e)) dialog.close();
  };
  dialog.addEventListener("pointerdown", down);
  dialog.addEventListener("pointerup", up);
  dialog.addEventListener("close", onClose);
  return () => {
    dialog.removeEventListener("pointerdown", down);
    dialog.removeEventListener("pointerup", up);
    dialog.removeEventListener("close", onClose);
  };
}

export function TriageDashboard({ initialIncidents }: TriageDashboardProps) {
  const [incidents, setIncidents] = useState<Incident[]>(initialIncidents);
  const [query, setQuery] = useState("");
  const [severityFilter, setSeverityFilter] = useState<Severity | "ALL">("ALL");
  const [statusFilter, setStatusFilter] = useState<TriageStatus | "ALL">("ALL");
  const [sortBy, setSortBy] = useState<"severity" | "updated">("severity");
  const [selected, setSelected] = useState<Incident | null>(null);
  const [createOpen, setCreateOpen] = useState(false);
  const [importOpen, setImportOpen] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [title, setTitle] = useState("");
  const [asset, setAsset] = useState("");
  const [severity, setSeverity] = useState<Severity>("HIGH");
  const [mitre, setMitre] = useState("T1190");
  const [owner, setOwner] = useState("Abhinav Kumar");
  const [summary, setSummary] = useState("");
  const [remediation, setRemediation] = useState("");

  const [importJson, setImportJson] = useState("");
  const [editStatus, setEditStatus] = useState<TriageStatus>("OPEN");
  const [editOwner, setEditOwner] = useState("");
  const [editRemediation, setEditRemediation] = useState("");

  const detailDialogRef = useRef<HTMLDialogElement>(null);
  const createDialogRef = useRef<HTMLDialogElement>(null);
  const importDialogRef = useRef<HTMLDialogElement>(null);

  useEffect(() => attachBackdropClose(detailDialogRef.current, () => setSelected(null)), []);
  useEffect(() => attachBackdropClose(createDialogRef.current, () => setCreateOpen(false)), []);
  useEffect(() => attachBackdropClose(importDialogRef.current, () => setImportOpen(false)), []);

  function openIncident(item: Incident) {
    setErrorMsg(null);
    setEditStatus(item.status);
    setEditOwner(item.owner);
    setEditRemediation(item.remediation);
    setSelected(item);
  }

  useEffect(() => {
    const dlg = detailDialogRef.current;
    if (!dlg) return;
    if (selected) {
      if (!dlg.open) dlg.showModal();
    } else if (dlg.open) {
      dlg.close();
    }
  }, [selected]);

  useEffect(() => {
    const dlg = createDialogRef.current;
    if (!dlg) return;
    if (createOpen && !dlg.open) dlg.showModal();
    if (!createOpen && dlg.open) dlg.close();
  }, [createOpen]);

  useEffect(() => {
    const dlg = importDialogRef.current;
    if (!dlg) return;
    if (importOpen && !dlg.open) dlg.showModal();
    if (!importOpen && dlg.open) dlg.close();
  }, [importOpen]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return incidents
      .filter((item) => {
        if (severityFilter !== "ALL" && item.severity !== severityFilter) return false;
        if (statusFilter !== "ALL" && item.status !== statusFilter) return false;
        if (!q) return true;
        return (
          item.id.toLowerCase().includes(q) ||
          item.title.toLowerCase().includes(q) ||
          item.asset.toLowerCase().includes(q) ||
          item.mitreTechnique.toLowerCase().includes(q) ||
          item.owner.toLowerCase().includes(q)
        );
      })
      .sort((a, b) => {
        if (sortBy === "severity") {
          const diff = SEVERITY_WEIGHT[b.severity] - SEVERITY_WEIGHT[a.severity];
          if (diff !== 0) return diff;
          return b.cvssScore - a.cvssScore;
        }
        return b.updatedAt.localeCompare(a.updatedAt);
      });
  }, [incidents, query, severityFilter, statusFilter, sortBy]);

  const metrics = useMemo(() => {
    const openCount = incidents.filter((i) => i.status === "OPEN" || i.status === "IN_REVIEW").length;
    const critCount = incidents.filter(
      (i) => i.severity === "CRITICAL" && i.status !== "VERIFIED",
    ).length;
    const resolvedCount = incidents.filter(
      (i) => i.status === "PATCHED" || i.status === "VERIFIED",
    ).length;
    const avgCvss = incidents.length
      ? (incidents.reduce((acc, i) => acc + i.cvssScore, 0) / incidents.length).toFixed(1)
      : "0.0";
    return { openCount, critCount, resolvedCount, avgCvss };
  }, [incidents]);

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    setErrorMsg(null);
    const res = await fetch("/api/incidents", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        title,
        asset,
        severity,
        mitreTechnique: mitre,
        owner,
        summary,
        remediation,
      }),
    });
    const payload = await res.json();
    if (!res.ok) {
      setErrorMsg(payload.error || "Unable to create incident.");
      return;
    }
    setIncidents((prev) => [payload.incident, ...prev]);
    setTitle("");
    setAsset("");
    setSummary("");
    setRemediation("");
    setCreateOpen(false);
  }

  async function handleUpdateSelected(e: React.FormEvent) {
    e.preventDefault();
    if (!selected) return;
    setErrorMsg(null);
    const res = await fetch(`/api/incidents/${encodeURIComponent(selected.id)}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        status: editStatus,
        owner: editOwner,
        remediation: editRemediation,
      }),
    });
    const payload = await res.json();
    if (!res.ok) {
      setErrorMsg(payload.error || "Unable to update incident.");
      return;
    }
    setIncidents((prev) => prev.map((i) => (i.id === payload.incident.id ? payload.incident : i)));
    setSelected(payload.incident);
  }

  async function handleDeleteSelected() {
    if (!selected) return;
    const res = await fetch(`/api/incidents/${encodeURIComponent(selected.id)}`, {
      method: "DELETE",
    });
    if (res.ok) {
      setIncidents((prev) => prev.filter((i) => i.id !== selected.id));
      setSelected(null);
    }
  }

  async function handleImport(e: React.FormEvent) {
    e.preventDefault();
    setErrorMsg(null);
    let parsed: unknown;
    try {
      parsed = JSON.parse(importJson);
    } catch {
      setErrorMsg("Input must be valid JSON from soc-log-analyzer --format json.");
      return;
    }
    const res = await fetch("/api/import", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(parsed),
    });
    const payload = await res.json();
    if (!res.ok) {
      setErrorMsg(payload.error || "Import failed.");
      return;
    }
    setIncidents((prev) => [...payload.incidents, ...prev]);
    setImportJson("");
    setImportOpen(false);
  }

  function handleExportCsv() {
    const csv = buildSafeCsv(filtered);
    const blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "triageboard-incidents.csv";
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="mx-auto max-w-7xl px-4 py-8 sm:px-6 lg:px-8">
      <header className="flex flex-col gap-4 border-b border-slate-800 pb-6 md:flex-row md:items-end md:justify-between">
        <div>
          <p className="font-mono text-xs uppercase tracking-[0.2em] text-sky-400">
            Security Operations &amp; AppSec Triage
          </p>
          <h1 className="mt-1 text-3xl font-semibold tracking-tight text-slate-100">TriageBoard</h1>
          <p className="mt-1 text-sm text-slate-400">
            Track vulnerability remediation, import JSON triage reports from soc-log-analyzer, and
            export formula-safe CSV audits.
          </p>
        </div>

        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => {
              setErrorMsg(null);
              setCreateOpen(true);
            }}
            className="min-h-[38px] rounded border border-sky-400 bg-sky-400 px-4 py-2 text-xs font-semibold uppercase tracking-wider text-slate-950 transition hover:bg-sky-300 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-400"
          >
            + New Finding
          </button>
          <button
            type="button"
            onClick={() => {
              setErrorMsg(null);
              setImportOpen(true);
            }}
            className="min-h-[38px] rounded border border-slate-700 px-4 py-2 text-xs font-semibold uppercase tracking-wider text-slate-200 transition hover:border-sky-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-400"
          >
            Import Log JSON
          </button>
          <button
            type="button"
            onClick={handleExportCsv}
            className="min-h-[38px] rounded border border-slate-700 px-4 py-2 text-xs font-semibold uppercase tracking-wider text-slate-200 transition hover:border-emerald-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-400"
          >
            Export CSV
          </button>
        </div>
      </header>

      <section aria-label="Triage summary metrics" className="mt-6 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-md border border-slate-800 bg-[#0e141e] p-4">
          <p className="font-mono text-[11px] uppercase tracking-wider text-slate-400">Open Queue</p>
          <p className="mt-2 font-mono text-2xl font-bold text-slate-100">{metrics.openCount}</p>
        </div>
        <div className="rounded-md border border-slate-800 bg-[#0e141e] p-4">
          <p className="font-mono text-[11px] uppercase tracking-wider text-slate-400">
            Unverified Critical
          </p>
          <p className="mt-2 font-mono text-2xl font-bold text-red-400">{metrics.critCount}</p>
        </div>
        <div className="rounded-md border border-slate-800 bg-[#0e141e] p-4">
          <p className="font-mono text-[11px] uppercase tracking-wider text-slate-400">
            Patched / Verified
          </p>
          <p className="mt-2 font-mono text-2xl font-bold text-emerald-400">
            {metrics.resolvedCount}
          </p>
        </div>
        <div className="rounded-md border border-slate-800 bg-[#0e141e] p-4">
          <p className="font-mono text-[11px] uppercase tracking-wider text-slate-400">Mean CVSS</p>
          <p className="mt-2 font-mono text-2xl font-bold text-sky-400">{metrics.avgCvss}</p>
        </div>
      </section>

      <section aria-label="Filter and sort findings" className="mt-6 grid gap-3 md:grid-cols-4">
        <div>
          <label htmlFor="search-input" className="mb-1 block text-xs text-slate-400">
            Search ID, title, asset, MITRE
          </label>
          <input
            id="search-input"
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="e.g. T1003 or arxos"
            className="w-full rounded border border-slate-700 bg-[#0e141e] px-3 py-2 text-sm text-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-400"
          />
        </div>
        <div>
          <label htmlFor="sev-select" className="mb-1 block text-xs text-slate-400">
            Severity
          </label>
          <select
            id="sev-select"
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value as Severity | "ALL")}
            className="w-full rounded border border-slate-700 bg-[#0e141e] px-3 py-2 text-sm text-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-400"
          >
            <option value="ALL">All Severities</option>
            {VALID_SEVERITIES.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
        </div>
        <div>
          <label htmlFor="status-select" className="mb-1 block text-xs text-slate-400">
            Workflow Status
          </label>
          <select
            id="status-select"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value as TriageStatus | "ALL")}
            className="w-full rounded border border-slate-700 bg-[#0e141e] px-3 py-2 text-sm text-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-400"
          >
            <option value="ALL">All Statuses</option>
            {VALID_STATUSES.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
        </div>
        <div>
          <label htmlFor="sort-select" className="mb-1 block text-xs text-slate-400">
            Sort By
          </label>
          <select
            id="sort-select"
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value as "severity" | "updated")}
            className="w-full rounded border border-slate-700 bg-[#0e141e] px-3 py-2 text-sm text-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-400"
          >
            <option value="severity">Highest Severity / CVSS</option>
            <option value="updated">Most Recently Updated</option>
          </select>
        </div>
      </section>

      <div
        tabIndex={0}
        role="region"
        aria-labelledby="triage-table-caption"
        className="table-wrapper mt-6 bg-[#0e141e]"
      >
        <table className="triage-table text-sm">
          <caption id="triage-table-caption" className="sr-only">
            Security findings and remediation workflow table
          </caption>
          <thead className="font-mono text-xs uppercase tracking-wider text-slate-400">
            <tr>
              <th scope="col">Finding</th>
              <th scope="col">Asset</th>
              <th scope="col">Severity</th>
              <th scope="col">CVSS</th>
              <th scope="col">Status</th>
              <th scope="col">MITRE</th>
              <th scope="col">Owner</th>
              <th scope="col">Action</th>
            </tr>
          </thead>
          <tbody>
            {filtered.map((item) => (
              <tr key={item.id} className="hover:bg-slate-900/50">
                <th scope="row" className="font-medium text-slate-100">
                  <span className="mr-2 font-mono text-xs text-sky-400">{item.id}</span>
                  {item.title}
                </th>
                <td className="font-mono text-xs text-slate-300">{item.asset}</td>
                <td>
                  <span
                    className={`inline-block rounded border px-2 py-0.5 font-mono text-[11px] font-semibold ${SEVERITY_BADGE[item.severity]}`}
                  >
                    {item.severity}
                  </span>
                </td>
                <td className="font-mono text-xs text-slate-300">{item.cvssScore.toFixed(1)}</td>
                <td>
                  <span
                    className={`inline-block rounded border px-2 py-0.5 font-mono text-[11px] ${STATUS_BADGE[item.status]}`}
                  >
                    {item.status}
                  </span>
                </td>
                <td className="font-mono text-xs text-slate-300">{item.mitreTechnique}</td>
                <td className="text-xs text-slate-300">{item.owner}</td>
                <td>
                  <button
                    type="button"
                    onClick={() => openIncident(item)}
                    className="min-h-[32px] rounded border border-slate-700 px-3 py-1 font-mono text-xs text-sky-300 hover:border-sky-400 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sky-400"
                  >
                    Inspect
                  </button>
                </td>
              </tr>
            ))}
            {filtered.length === 0 && (
              <tr>
                <td colSpan={8} className="py-8 text-center text-sm text-slate-400">
                  No findings match the current filters.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {/* Incident Detail & Remediation Dialog */}
      <dialog
        ref={detailDialogRef}
        {...({ closedby: "any" } as Record<string, string>)}
        aria-labelledby="detail-dialog-title"
        className="m-auto w-[min(calc(100%-2rem),44rem)] rounded-md border border-slate-700 bg-[#0e141e] p-6 text-slate-100"
      >
        {selected && (
          <div>
            <div className="flex items-start justify-between gap-4 border-b border-slate-800 pb-4">
              <div>
                <p className="font-mono text-xs text-sky-400">
                  {selected.id} · {selected.source} · {selected.mitreTechnique}
                </p>
                <h1 id="detail-dialog-title" className="mt-1 text-xl font-semibold">
                  {selected.title}
                </h1>
              </div>
              <button
                type="button"
                onClick={() => setSelected(null)}
                className="min-h-[34px] rounded border border-slate-700 px-3 py-1 text-xs uppercase tracking-wider text-slate-300 hover:border-sky-400"
              >
                Close
              </button>
            </div>

            <p className="mt-4 text-sm leading-relaxed text-slate-300">{selected.summary}</p>

            {errorMsg && <p className="mt-3 text-xs text-red-400">{errorMsg}</p>}

            <form onSubmit={handleUpdateSelected} className="mt-5 space-y-4">
              <div className="grid gap-3 sm:grid-cols-2">
                <div>
                  <label htmlFor="edit-status" className="mb-1 block text-xs text-slate-400">
                    Workflow Status
                  </label>
                  <select
                    id="edit-status"
                    value={editStatus}
                    onChange={(e) => setEditStatus(e.target.value as TriageStatus)}
                    className="w-full rounded border border-slate-700 bg-[#070a0f] px-3 py-2 text-sm"
                  >
                    {VALID_STATUSES.map((s) => (
                      <option key={s} value={s}>
                        {s}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label htmlFor="edit-owner" className="mb-1 block text-xs text-slate-400">
                    Owner
                  </label>
                  <input
                    id="edit-owner"
                    type="text"
                    value={editOwner}
                    onChange={(e) => setEditOwner(e.target.value)}
                    className="w-full rounded border border-slate-700 bg-[#070a0f] px-3 py-2 text-sm"
                  />
                </div>
              </div>

              <div>
                <label htmlFor="edit-remediation" className="mb-1 block text-xs text-slate-400">
                  Remediation &amp; Verification Notes
                </label>
                <textarea
                  id="edit-remediation"
                  rows={3}
                  value={editRemediation}
                  onChange={(e) => setEditRemediation(e.target.value)}
                  className="w-full rounded border border-slate-700 bg-[#070a0f] px-3 py-2 text-sm"
                />
              </div>

              <div className="flex flex-wrap justify-between gap-3 pt-2">
                <button
                  type="submit"
                  className="min-h-[38px] rounded border border-sky-400 bg-sky-400 px-4 py-2 text-xs font-semibold uppercase tracking-wider text-slate-950"
                >
                  Save Changes
                </button>
                <button
                  type="button"
                  onClick={handleDeleteSelected}
                  className="min-h-[38px] rounded border border-red-500/40 px-4 py-2 text-xs font-semibold uppercase tracking-wider text-red-400 hover:bg-red-500/10"
                >
                  Delete Finding
                </button>
              </div>
            </form>

            <div className="mt-6 border-t border-slate-800 pt-4">
              <p className="font-mono text-xs uppercase tracking-wider text-slate-400">Audit Log</p>
              <ul className="mt-2 space-y-1.5 text-xs text-slate-400">
                {selected.audit.map((entry, idx) => (
                  <li key={idx}>
                    <span className="font-mono text-slate-500">{entry.at}</span> —{" "}
                    <strong className="text-slate-300">{entry.actor}</strong>: {entry.action}
                  </li>
                ))}
              </ul>
            </div>
          </div>
        )}
      </dialog>

      {/* New Finding Dialog */}
      <dialog
        ref={createDialogRef}
        {...({ closedby: "any" } as Record<string, string>)}
        aria-labelledby="create-dialog-title"
        className="m-auto w-[min(calc(100%-2rem),38rem)] rounded-md border border-slate-700 bg-[#0e141e] p-6 text-slate-100"
      >
        <div className="flex items-center justify-between border-b border-slate-800 pb-3">
          <h1 id="create-dialog-title" className="text-lg font-semibold">
            Log Security Finding
          </h1>
          <button
            type="button"
            onClick={() => setCreateOpen(false)}
            className="min-h-[32px] rounded border border-slate-700 px-3 py-1 text-xs uppercase text-slate-300"
          >
            Cancel
          </button>
        </div>

        {errorMsg && <p className="mt-3 text-xs text-red-400">{errorMsg}</p>}

        <form onSubmit={handleCreate} className="mt-4 space-y-3">
          <div>
            <label htmlFor="new-title" className="mb-1 block text-xs text-slate-400">
              Title
            </label>
            <input
              id="new-title"
              required
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="e.g. Reflected XSS in query parameter"
              className="w-full rounded border border-slate-700 bg-[#070a0f] px-3 py-2 text-sm"
            />
          </div>
          <div className="grid gap-3 sm:grid-cols-3">
            <div>
              <label htmlFor="new-asset" className="mb-1 block text-xs text-slate-400">
                Target Asset
              </label>
              <input
                id="new-asset"
                required
                value={asset}
                onChange={(e) => setAsset(e.target.value)}
                placeholder="web-api-01"
                className="w-full rounded border border-slate-700 bg-[#070a0f] px-3 py-2 text-sm"
              />
            </div>
            <div>
              <label htmlFor="new-severity" className="mb-1 block text-xs text-slate-400">
                Severity
              </label>
              <select
                id="new-severity"
                value={severity}
                onChange={(e) => setSeverity(e.target.value as Severity)}
                className="w-full rounded border border-slate-700 bg-[#070a0f] px-3 py-2 text-sm"
              >
                {VALID_SEVERITIES.map((s) => (
                  <option key={s} value={s}>
                    {s}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="new-mitre" className="mb-1 block text-xs text-slate-400">
                MITRE Technique
              </label>
              <input
                id="new-mitre"
                value={mitre}
                onChange={(e) => setMitre(e.target.value)}
                placeholder="T1190"
                className="w-full rounded border border-slate-700 bg-[#070a0f] px-3 py-2 text-sm"
              />
            </div>
          </div>
          <div>
            <label htmlFor="new-owner" className="mb-1 block text-xs text-slate-400">
              Owner
            </label>
            <input
              id="new-owner"
              value={owner}
              onChange={(e) => setOwner(e.target.value)}
              className="w-full rounded border border-slate-700 bg-[#070a0f] px-3 py-2 text-sm"
            />
          </div>
          <div>
            <label htmlFor="new-summary" className="mb-1 block text-xs text-slate-400">
              Summary
            </label>
            <textarea
              id="new-summary"
              rows={2}
              value={summary}
              onChange={(e) => setSummary(e.target.value)}
              className="w-full rounded border border-slate-700 bg-[#070a0f] px-3 py-2 text-sm"
            />
          </div>
          <div>
            <label htmlFor="new-remediation" className="mb-1 block text-xs text-slate-400">
              Planned Remediation
            </label>
            <textarea
              id="new-remediation"
              rows={2}
              value={remediation}
              onChange={(e) => setRemediation(e.target.value)}
              className="w-full rounded border border-slate-700 bg-[#070a0f] px-3 py-2 text-sm"
            />
          </div>
          <button
            type="submit"
            className="min-h-[38px] rounded border border-sky-400 bg-sky-400 px-4 py-2 text-xs font-semibold uppercase tracking-wider text-slate-950"
          >
            Create Finding
          </button>
        </form>
      </dialog>

      {/* Import soc-log-analyzer JSON Dialog */}
      <dialog
        ref={importDialogRef}
        {...({ closedby: "any" } as Record<string, string>)}
        aria-labelledby="import-dialog-title"
        className="m-auto w-[min(calc(100%-2rem),38rem)] rounded-md border border-slate-700 bg-[#0e141e] p-6 text-slate-100"
      >
        <div className="flex items-center justify-between border-b border-slate-800 pb-3">
          <h1 id="import-dialog-title" className="text-lg font-semibold">
            Import soc-log-analyzer JSON
          </h1>
          <button
            type="button"
            onClick={() => setImportOpen(false)}
            className="min-h-[32px] rounded border border-slate-700 px-3 py-1 text-xs uppercase text-slate-300"
          >
            Cancel
          </button>
        </div>

        {errorMsg && <p className="mt-3 text-xs text-red-400">{errorMsg}</p>}

        <form onSubmit={handleImport} className="mt-4 space-y-3">
          <label htmlFor="import-json" className="block text-xs text-slate-400">
            Paste JSON produced by <code>soc-log-analyzer analyze --format json</code>
          </label>
          <textarea
            id="import-json"
            rows={7}
            value={importJson}
            onChange={(e) => setImportJson(e.target.value)}
            placeholder='{"log_path":"auth.log","log_type":"auth","findings":[...]}'
            className="w-full rounded border border-slate-700 bg-[#070a0f] px-3 py-2 font-mono text-xs"
            required
          />
          <button
            type="submit"
            className="min-h-[38px] rounded border border-sky-400 bg-sky-400 px-4 py-2 text-xs font-semibold uppercase tracking-wider text-slate-950"
          >
            Import Findings
          </button>
        </form>
      </dialog>
    </div>
  );
}
