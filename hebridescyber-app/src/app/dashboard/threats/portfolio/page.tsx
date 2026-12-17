"use client";

import Link from "next/link";
import { ArrowLeft } from "lucide-react";
import PlanUpsell from "@/components/PlanUpsell";
import { useAppSession } from "@/components/app-shell/AppShell";
import { PortfolioView } from "@/components/threatWatch/PortfolioView";
import { Alert } from "@/components/ui/alert";
import { PageHeader } from "@/components/ui/page-header";
import { planIncludes } from "@/lib/planAccess";
import { THREAT_PORTFOLIO_TIER } from "@/lib/threatWatch/config";

// Every client on one page: the Agency plan of the person looking. The API
// checks it again, and each client's own plan decides what it shows.
export default function ThreatPortfolioPage() {
  const { accessToken, plan } = useAppSession();
  return (
    <div className="space-y-6">
      <Link href="/dashboard/threats" className="inline-flex min-h-6 items-center gap-1.5 text-sm text-neon max-md:min-h-11 hover:underline">
        <ArrowLeft className="size-4" aria-hidden="true" />
        All threats
      </Link>
      <PageHeader eyebrow="$ ./threats/portfolio" title="Threats across your clients" description="Every account whose team you're on, against the major threats on the board: who is exposed, who is past a deadline, and who we couldn't check." />
      {planIncludes(plan, THREAT_PORTFOLIO_TIER) ? (
        <PortfolioView token={accessToken} />
      ) : (
        <>
          <Alert title="Every client on one page is part of the Agency plan">You can still open each account you&apos;re on from the Account list on the threat board.</Alert>
          <PlanUpsell plan={plan} />
        </>
      )}
    </div>
  );
}
