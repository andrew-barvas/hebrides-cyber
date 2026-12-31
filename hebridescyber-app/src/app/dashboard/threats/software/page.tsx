"use client";

import { Suspense } from "react";
import Link from "next/link";
import { ArrowLeft } from "lucide-react";
import { useSearchParams } from "next/navigation";
import PlanUpsell from "@/components/PlanUpsell";
import { useAppSession } from "@/components/app-shell/AppShell";
import { AccountPicker } from "@/components/threatWatch/AccountPicker";
import { SoftwareLists } from "@/components/threatWatch/SoftwareLists";
import { PageHeader } from "@/components/ui/page-header";
import { planIncludes } from "@/lib/planAccess";
import { THREAT_EXPOSURES_TIER } from "@/lib/threatWatch/config";

// ?account=<owner id> opens a team's lists, on the team owner's plan, which the
// API checks. ?client=<id> starts with one client's.
function Lists() {
  const params = useSearchParams();
  const account = params?.get("account") ?? "";
  const client = params?.get("client") ?? "";
  const { accessToken, plan } = useAppSession();
  const allowed = account !== "" || planIncludes(plan, THREAT_EXPOSURES_TIER);
  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Link href={`/dashboard/threats${account ? `?account=${encodeURIComponent(account)}` : ""}`} className="inline-flex min-h-6 items-center max-md:min-h-11 gap-1.5 text-sm text-neon hover:underline">
          <ArrowLeft className="size-4" aria-hidden="true" />
          All threats
        </Link>
        <AccountPicker token={accessToken} account={account} path="/dashboard/threats/software" />
      </div>
      {allowed ? <SoftwareLists key={`${account}|${client}`} token={accessToken} account={account} client={client} /> : <PlanUpsell plan={plan} />}
    </>
  );
}

export default function SoftwarePage() {
  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="$ ./threats/software"
        title="Software parts lists"
        description="Upload the parts list (SBOM) a supplier or your own build gives you, and see which parts have known flaws, which are being exploited, and the version that fixes them."
      />
      <Suspense fallback={null}>
        <Lists />
      </Suspense>
    </div>
  );
}
