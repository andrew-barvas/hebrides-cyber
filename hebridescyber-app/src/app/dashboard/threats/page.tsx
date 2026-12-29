"use client";

import Link from "next/link";
import { Suspense } from "react";
import { useSearchParams } from "next/navigation";
import PlanUpsell from "@/components/PlanUpsell";
import { useAppSession } from "@/components/app-shell/AppShell";
import { AccountPicker } from "@/components/threatWatch/AccountPicker";
import { CoveragePanel } from "@/components/threatWatch/CoveragePanel";
import { ListedPanel } from "@/components/threatWatch/ListedPanel";
import { BOARD_PATH, ThreatBoard } from "@/components/threatWatch/ThreatBoard";
import { TrendsPanel } from "@/components/threatWatch/TrendsPanel";
import { Button } from "@/components/ui/button";
import { PageHeader } from "@/components/ui/page-header";
import { planIncludes } from "@/lib/planAccess";
import { THREAT_BOARD_TIER, THREAT_EXPOSURES_TIER, THREAT_PORTFOLIO_TIER } from "@/lib/threatWatch/config";

// ?account=<owner id> opens a team's board, on the team owner's plan, which
// the API checks: your own plan doesn't come into it.
function Board() {
  const account = useSearchParams()?.get("account") ?? "";
  const { accessToken, plan } = useAppSession();
  const allowed = account !== "" || planIncludes(plan, THREAT_BOARD_TIER);
  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <AccountPicker token={accessToken} account={account} path={BOARD_PATH} />
        {allowed && (
          <div className="flex flex-wrap gap-4">
            <Link href={`${BOARD_PATH}/exposures${account ? `?account=${encodeURIComponent(account)}` : ""}`} className="inline-flex min-h-6 items-center max-md:min-h-11 text-sm font-medium text-neon hover:underline">
              See every exposure
            </Link>
            <Link href={`${BOARD_PATH}/report${account ? `?account=${encodeURIComponent(account)}` : ""}`} className="inline-flex min-h-6 items-center max-md:min-h-11 text-sm font-medium text-neon hover:underline">
              Reports
            </Link>
            {/* Your own lists only, so not while looking at a team's board. */}
            {account === "" && planIncludes(plan, THREAT_EXPOSURES_TIER) && (
              <Link href={`${BOARD_PATH}/software`} className="inline-flex min-h-6 items-center max-md:min-h-11 text-sm font-medium text-neon hover:underline">
                Software parts lists
              </Link>
            )}
          </div>
        )}
      </div>
      {allowed ? (
        <>
          <ThreatBoard key={account} token={accessToken} account={account || undefined} />
          <ListedPanel key={`listed-${account}`} token={accessToken} account={account || undefined} />
          <CoveragePanel key={`gaps-${account}`} token={accessToken} account={account || undefined} />
          <TrendsPanel key={`trends-${account}`} token={accessToken} account={account || undefined} />
        </>
      ) : (
        <PlanUpsell plan={plan} />
      )}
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
