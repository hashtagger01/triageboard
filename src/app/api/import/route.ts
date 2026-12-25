import { NextRequest, NextResponse } from "next/server";
import { parseSocReport } from "@/lib/security";
import { nextIncidentId, readIncidents, writeIncidents } from "@/lib/store";
import type { Incident } from "@/lib/types";

export async function POST(req: NextRequest) {
  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: "Invalid JSON payload." }, { status: 400 });
  }

  const parsed = parseSocReport(body);
  if (!parsed.ok) {
    return NextResponse.json({ error: parsed.error }, { status: 400 });
  }
  if (parsed.items.length === 0) {
    return NextResponse.json({ error: "No findings found inside report." }, { status: 400 });
  }

  const existing = readIncidents();
  const now = new Date().toISOString();
  const created: Incident[] = [];
  let current = [...existing];

  for (const draft of parsed.items) {
    const id = nextIncidentId(current);
    const record: Incident = {
      id,
      ...draft,
      createdAt: now,
      updatedAt: now,
      audit: [
        {
          at: now,
          actor: "soc-log-analyzer-import",
          action: `Imported ${draft.severity} finding (${draft.mitreTechnique})`,
        },
      ],
    };
    created.push(record);
    current = [record, ...current];
  }

  writeIncidents(current);
  return NextResponse.json({ imported: created.length, incidents: created }, { status: 201 });
}
