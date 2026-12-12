"use client";

import Link from "next/link";
import KitWatch from "@/components/KitWatch";
import PlanUpsell from "@/components/PlanUpsell";
import { useAppSession } from "@/components/app-shell/AppShell";
import { PageHeader } from "@/components/ui/page-header";
import { planIncludes } from "@/lib/planAccess";
import { KIT_WATCH_TIER } from "@/lib/kitWatch/tier";

export default function KitWatchPage() {
  const { accessToken, plan } = useAppSession();
  const allowed = planIncludes(plan, KIT_WATCH_TIER);

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="$ ./cyber-essentials/kit"
        title="Kit Watch"
        description="The routers, firewalls, file storage, cameras and software in your office, where a website scan never looks. We alert you only when one has a flaw on CISA's list of vulnerabilities attackers are actively exploiting, or stops getting security updates, and keep the dates you fixed them as Cyber Essentials patching evidence."
        actions={
          <div className="flex flex-wrap gap-4">
            <Link href="/dashboard/cyber-essentials" className="text-sm text-neon hover:underline">
              Cyber Essentials readiness
            </Link>
            <Link href="/dashboard/cyber-essentials/devices" className="text-sm text-neon hover:underline">
              Device patching
            </Link>
          </div>
        }
      />
      {allowed ? <KitWatch token={accessToken} /> : <PlanUpsell plan={plan} />}
    </div>
  );
}
