"use client";

import { useParams } from "next/navigation";
import PlanUpsell from "@/components/PlanUpsell";
import { useAppSession } from "@/components/app-shell/AppShell";
import { ThreatDetail } from "@/components/threatWatch/ThreatBoard";
import { PageHeader } from "@/components/ui/page-header";
import { planIncludes } from "@/lib/planAccess";
import { THREAT_BOARD_TIER } from "@/lib/threatWatch/config";

export default function ThreatPage() {
  const slug = useParams<{ slug: string }>()?.slug ?? "";
  const { accessToken, plan } = useAppSession();
  if (!planIncludes(plan, THREAT_BOARD_TIER)) {
    return (
      <div className="space-y-6">
        <PageHeader eyebrow="$ ./threats" title="Threat Watch" />
        <PlanUpsell plan={plan} />
      </div>
    );
  }
  return <ThreatDetail token={accessToken} slug={slug} />;
}
