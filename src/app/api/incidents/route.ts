import { NextRequest, NextResponse } from "next/server";
import { validateCreate } from "@/lib/security";
import { nextIncidentId, readIncidents, writeIncidents } from "@/lib/store";
import type { Incident } from "@/lib/types";

export function GET() {
  return NextResponse.json({ incidents: readIncidents() });
}

export async function POST(req: NextRequest) {
  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: "Invalid JSON payload." }, { status: 400 });
  }

  const checked = validateCreate(body);
  if (!checked.ok) {
    return NextResponse.json({ error: checked.error }, { status: 400 });
  }

  const items = readIncidents();
  const now = new Date().toISOString();
  const created: Incident = {
    id: nextIncidentId(items),
    ...checked.data,
    createdAt: now,
    updatedAt: now,
    audit: [
      {
        at: now,
        actor: checked.data.owner,
        action: `Created ${checked.data.severity} incident (${checked.data.status})`,
      },
    ],
  };

  const next = [created, ...items];
  writeIncidents(next);
  return NextResponse.json({ incident: created }, { status: 201 });
}
