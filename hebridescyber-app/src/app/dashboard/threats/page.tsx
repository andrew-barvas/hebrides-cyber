"use client";

import PlanUpsell from "@/components/PlanUpsell";
import { useAppSession } from "@/components/app-shell/AppShell";
import { ThreatBoard } from "@/components/threatWatch/ThreatBoard";
import { PageHeader } from "@/components/ui/page-header";
import { planIncludes } from "@/lib/planAccess";
import { THREAT_BOARD_TIER } from "@/lib/threatWatch/config";

export default function ThreatsPage() {
  const { accessToken, plan } = useAppSession();
  const allowed = planIncludes(plan, THREAT_BOARD_TIER);
  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="$ ./threats"
        title="Threat Watch"
        description="The few major security threats each month that a small business needs to act on: what each one is, how actively it is being exploited, and how to fix it."
      />
      {allowed ? <ThreatBoard token={accessToken} /> : <PlanUpsell plan={plan} />}
    </div>
  );
}
