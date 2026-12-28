"use client";

import Link from "next/link";
import { ArrowLeft } from "lucide-react";
import PlanUpsell from "@/components/PlanUpsell";
import { useAppSession } from "@/components/app-shell/AppShell";
import { SoftwareLists } from "@/components/threatWatch/SoftwareLists";
import { PageHeader } from "@/components/ui/page-header";
import { planIncludes } from "@/lib/planAccess";
import { THREAT_EXPOSURES_TIER } from "@/lib/threatWatch/config";

export default function SoftwarePage() {
  const { accessToken, plan } = useAppSession();
  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="$ ./threats/software"
        title="Software parts lists"
        description="Upload the parts list (SBOM) a supplier or your own build gives you, and see which parts have known flaws, which are being exploited, and the version that fixes them."
      />
      <Link href="/dashboard/threats" className="inline-flex min-h-6 items-center max-md:min-h-11 gap-1.5 text-sm text-neon hover:underline">
        <ArrowLeft className="size-4" aria-hidden="true" />
        All threats
      </Link>
      {planIncludes(plan, THREAT_EXPOSURES_TIER) ? <SoftwareLists token={accessToken} /> : <PlanUpsell plan={plan} />}
    </div>
  );
}
