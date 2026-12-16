"use client";

import { Suspense } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import PlanUpsell from "@/components/PlanUpsell";
import { useAppSession } from "@/components/app-shell/AppShell";
import { AccountPicker } from "@/components/threatWatch/AccountPicker";
import { CoveragePanel } from "@/components/threatWatch/CoveragePanel";
import { BOARD_PATH, ThreatBoard } from "@/components/threatWatch/ThreatBoard";
import { PageHeader } from "@/components/ui/page-header";
import { planIncludes } from "@/lib/planAccess";
import { THREAT_BOARD_TIER } from "@/lib/threatWatch/config";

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
          <Link href={`${BOARD_PATH}/exposures${account ? `?account=${encodeURIComponent(account)}` : ""}`} className="inline-flex min-h-6 items-center max-md:min-h-11 text-sm font-medium text-neon hover:underline">
            See every exposure
          </Link>
        )}
      </div>
      {allowed ? (
        <>
          <ThreatBoard key={account} token={accessToken} account={account || undefined} />
          <CoveragePanel key={`gaps-${account}`} token={accessToken} account={account || undefined} />
        </>
      ) : (
        <PlanUpsell plan={plan} />
      )}
    </>
  );
}

export default function ThreatsPage() {
  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="$ ./threats"
        title="Threat Watch"
        description="The few major security threats each month that a small business needs to act on: what each one is, how actively it is being exploited, and how to fix it."
      />
      <Suspense fallback={null}>
        <Board />
      </Suspense>
    </div>
  );
}
