"use client";

import Link from "next/link";
import { Suspense } from "react";
import { useSearchParams } from "next/navigation";
import PlanUpsell from "@/components/PlanUpsell";
import { useAppSession } from "@/components/app-shell/AppShell";
import { AccountPicker } from "@/components/threatWatch/AccountPicker";
import { BOARD_PATH, ThreatBoard } from "@/components/threatWatch/ThreatBoard";
import { Button } from "@/components/ui/button";
import { PageHeader } from "@/components/ui/page-header";
import { planIncludes } from "@/lib/planAccess";
import { THREAT_BOARD_TIER, THREAT_PORTFOLIO_TIER } from "@/lib/threatWatch/config";

// ?account=<owner id> opens a team's board, on the team owner's plan, which
// the API checks: your own plan doesn't come into it.
function Board() {
  const account = useSearchParams()?.get("account") ?? "";
  const { accessToken, plan } = useAppSession();
  const allowed = account !== "" || planIncludes(plan, THREAT_BOARD_TIER);
  return (
    <>
      <AccountPicker token={accessToken} account={account} path={BOARD_PATH} />
      {allowed ? <ThreatBoard key={account} token={accessToken} account={account || undefined} /> : <PlanUpsell plan={plan} />}
    </>
  );
}

export default function ThreatsPage() {
  const { plan } = useAppSession();
  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="$ ./threats"
        title="Threat Watch"
        description="The few major security threats each month that a small business needs to act on: what each one is, how actively it is being exploited, and how to fix it."
        actions={
          planIncludes(plan, THREAT_PORTFOLIO_TIER) && (
            <Button asChild variant="secondary" size="sm">
              <Link href="/dashboard/threats/portfolio">All clients</Link>
            </Button>
          )
        }
      />
      <Suspense fallback={null}>
        <Board />
      </Suspense>
    </div>
  );
}
