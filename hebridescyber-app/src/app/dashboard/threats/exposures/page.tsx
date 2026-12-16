"use client";

import { Suspense, useState } from "react";
import Link from "next/link";
import { ArrowLeft } from "lucide-react";
import { useSearchParams } from "next/navigation";
import PlanUpsell from "@/components/PlanUpsell";
import { useAppSession } from "@/components/app-shell/AppShell";
import { AccountPicker } from "@/components/threatWatch/AccountPicker";
import { ExposureExplorer } from "@/components/threatWatch/ExposureExplorer";
import { PageHeader } from "@/components/ui/page-header";
import { planIncludes } from "@/lib/planAccess";
import { THREAT_EXPOSURES_TIER } from "@/lib/threatWatch/config";

// ?account=<owner id> opens a team's list, on the team owner's plan, which the
// API checks: your own plan doesn't come into it. The rest of the address is
// the list itself (filters.ts).
function Exposures() {
  const params = useSearchParams();
  const account = params?.get("account") ?? "";
  // The explorer writes the address as it changes; only the first one is an instruction.
  const [first] = useState(() => ({ account, query: params?.toString() ?? "" }));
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
        <AccountPicker token={accessToken} account={account} path="/dashboard/threats/exposures" />
      </div>
      {allowed ? <ExposureExplorer key={account} token={accessToken} account={account || undefined} initialQuery={account === first.account ? first.query : ""} /> : <PlanUpsell plan={plan} />}
    </>
  );
}

export default function ExposuresPage() {
  return (
    <div className="space-y-6">
      <PageHeader eyebrow="$ ./threats/exposures" title="Exposures" description="Every asset we've checked against every threat on the board, most urgent first." />
      <Suspense fallback={null}>
        <Exposures />
      </Suspense>
    </div>
  );
}
