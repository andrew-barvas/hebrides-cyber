"use client";

import { Suspense } from "react";
import { useParams, useSearchParams } from "next/navigation";
import PlanUpsell from "@/components/PlanUpsell";
import { useAppSession } from "@/components/app-shell/AppShell";
import { ThreatDetail } from "@/components/threatWatch/ThreatBoard";
import { PageHeader } from "@/components/ui/page-header";
import { planIncludes } from "@/lib/planAccess";
import { THREAT_BOARD_TIER } from "@/lib/threatWatch/config";

// ?account=<owner id> opens a team's threat, on the team owner's plan, which
// the API checks: your own plan doesn't come into it.
function Threat() {
  const slug = useParams<{ slug: string }>()?.slug ?? "";
  const account = useSearchParams()?.get("account") ?? "";
  const { accessToken, plan } = useAppSession();
  if (!account && !planIncludes(plan, THREAT_BOARD_TIER)) {
    return (
      <div className="space-y-6">
        <PageHeader eyebrow="$ ./threats" title="Threat Watch" />
        <PlanUpsell plan={plan} />
      </div>
    );
  }
  return <ThreatDetail key={account} token={accessToken} slug={slug} account={account || undefined} />;
}

export default function ThreatPage() {
  return (
    <Suspense fallback={null}>
      <Threat />
    </Suspense>
  );
}
