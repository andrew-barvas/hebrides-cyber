"use client";

import ClientsPanel from "@/components/ClientsPanel";
import KeptClients from "@/components/KeptClients";
import PlanUpsell from "@/components/PlanUpsell";
import { useAppSession } from "@/components/app-shell/AppShell";
import { PageHeader } from "@/components/ui/page-header";
import { planIncludes } from "@/lib/planAccess";

export default function ClientsPage() {
  const { accessToken, plan } = useAppSession();

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="$ ./clients"
        title="Clients"
        description="Every client you look after, with those who most need help first. Group your sites by client, and send each one a report with their name on it."
      />
      {planIncludes(plan, "agency") ? (
        <ClientsPanel token={accessToken} />
      ) : (
        <>
          <p className="text-sm text-cybertext">Clients are part of the Agency plan.</p>
          <PlanUpsell plan={plan} />
          <KeptClients token={accessToken} />
        </>
      )}
    </div>
  );
}
