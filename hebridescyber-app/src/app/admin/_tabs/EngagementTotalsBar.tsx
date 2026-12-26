// What needs attention across every engagement (src/lib/engagementTotals.ts).
import { Alert } from "@/components/ui/alert";
import { StatCard } from "@/components/ui/stat-card";
import { ENDING_SOON_DAYS, type EngagementTotals } from "@/lib/engagementTotals";

export default function EngagementTotalsBar({ totals }: { totals: EngagementTotals | null }) {
  if (!totals) return <Alert variant="warning">We couldn&apos;t count the open engagements, so some may need attention that isn&apos;t shown here.</Alert>;
  return (
    <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
      <StatCard label="Being set up" value={totals.settingUp} hint="Not signed yet" />
      <StatCard label="Testing now" value={totals.testing} tone="brand" hint={totals.endingSoon > 0 ? `${totals.endingSoon} ending within ${ENDING_SOON_DAYS} days` : undefined} />
      <StatCard label="Past their end date" value={totals.overdue} tone={totals.overdue > 0 ? "danger" : "default"} hint="Move on or stop" />
      <StatCard label="Report or close" value={totals.reporting} hint="Testing finished" />
    </div>
  );
}
