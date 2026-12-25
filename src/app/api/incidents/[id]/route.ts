import { NextRequest, NextResponse } from "next/server";
import { validatePatch } from "@/lib/security";
import { readIncidents, writeIncidents } from "@/lib/store";

type RouteContext = { params: Promise<{ id: string }> };

export async function PATCH(req: NextRequest, { params }: RouteContext) {
  const { id } = await params;
  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: "Invalid JSON payload." }, { status: 400 });
  }

  const checked = validatePatch(body);
  if (!checked.ok) {
    return NextResponse.json({ error: checked.error }, { status: 400 });
  }

  const items = readIncidents();
  const idx = items.findIndex((i) => i.id === id);
  if (idx === -1) {
    return NextResponse.json({ error: "Incident not found." }, { status: 404 });
  }

  const existing = items[idx];
  const now = new Date().toISOString();
  const changes: string[] = [];
  if (checked.data.status && checked.data.status !== existing.status) {
    changes.push(`Status ${existing.status} -> ${checked.data.status}`);
  }
  if (checked.data.severity && checked.data.severity !== existing.severity) {
    changes.push(`Severity ${existing.severity} -> ${checked.data.severity}`);
  }
  if (checked.data.owner && checked.data.owner !== existing.owner) {
    changes.push(`Owner -> ${checked.data.owner}`);
  }
  if (checked.data.remediation !== undefined && checked.data.remediation !== existing.remediation) {
    changes.push("Updated remediation notes");
  }

  const updated = {
    ...existing,
    ...checked.data,
    updatedAt: now,
    audit: [
      ...existing.audit,
      {
        at: now,
        actor: checked.data.owner ?? existing.owner,
        action: changes.join("; ") || "Updated incident record",
      },
    ],
  };

  items[idx] = updated;
  writeIncidents(items);
  return NextResponse.json({ incident: updated });
}

export async function DELETE(_req: NextRequest, { params }: RouteContext) {
  const { id } = await params;
  const items = readIncidents();
  const filtered = items.filter((i) => i.id !== id);
  if (filtered.length === items.length) {
    return NextResponse.json({ error: "Incident not found." }, { status: 404 });
  }
  writeIncidents(filtered);
  return NextResponse.json({ deleted: id });
}
