import { TriageDashboard } from "@/components/TriageDashboard";
import { readIncidents } from "@/lib/store";

export const dynamic = "force-dynamic";

export default function HomePage() {
  const incidents = readIncidents();
  return (
    <main>
      <TriageDashboard initialIncidents={incidents} />
    </main>
  );
}
