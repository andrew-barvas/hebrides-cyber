"use client";

import { Suspense } from "react";
import Link from "next/link";
import { ArrowLeft } from "lucide-react";
import { useSearchParams } from "next/navigation";
import PlanUpsell from "@/components/PlanUpsell";
import { useAppSession } from "@/components/app-shell/AppShell";
import { AccountPicker } from "@/components/threatWatch/AccountPicker";
import { ReportCenter } from "@/components/threatWatch/ReportCenter";
import { TrendsPanel } from "@/components/threatWatch/TrendsPanel";
import { PageHeader } from "@/components/ui/page-header";
import { planIncludes } from "@/lib/planAccess";
import { THREAT_EXPOSURES_TIER } from "@/lib/threatWatch/config";

// ?account=<owner id> for a team's reports, on the team owner's plan, which the API checks.
function Reports() {
  const account = useSearchParams()?.get("account") ?? "";
  const { accessToken, plan } = useAppSession();
  const allowed = account !== "" || planIncludes(plan, THREAT_EXPOSURES_TIER);
  const board = `/dashboard/threats${account ? `?account=${encodeURIComponent(account)}` : ""}`;
  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Link href={board} className="inline-flex min-h-6 items-center max-md:min-h-11 gap-1.5 text-sm text-neon hover:underline">
          <ArrowLeft className="size-4" aria-hidden="true" />
          All threats
        </Link>
        <AccountPicker token={accessToken} account={account} path="/dashboard/threats/report" />
      </div>
      {allowed ? (
        <>
          <ReportCenter key={account} token={accessToken} account={account || undefined} />
          <TrendsPanel key={`trends-${account}`} token={accessToken} account={account || undefined} />
        </>
      ) : (
        <PlanUpsell plan={plan} />
      )}
    </>
  );
}

export default function ThreatReportsPage() {
  return (
    <div className="space-y-6">
      <PageHeader eyebrow="$ ./threats/report" title="Threat Watch reports" description="A report on one account's exposures, made now or sent by email on a schedule, with a one-page summary for a board or owner." />
      <Suspense fallback={null}>
        <Reports />
      </Suspense>
    </div>
  );
}
