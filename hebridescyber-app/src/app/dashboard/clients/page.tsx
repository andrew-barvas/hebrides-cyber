"use client";

import { useState } from "react";
import ClientsPanel from "@/components/ClientsPanel";
import KeptClients from "@/components/KeptClients";
import PlanUpsell from "@/components/PlanUpsell";
import { useAppSession } from "@/components/app-shell/AppShell";
import { AccountSelect } from "@/components/threatWatch/AccountPicker";
import { PageHeader } from "@/components/ui/page-header";
import { Skeleton } from "@/components/ui/skeleton";
import { planIncludes } from "@/lib/planAccess";

export default function ClientsPage() {
  const { accessToken, plan, clientTeams } = useAppSession();
  const [picked, setPicked] = useState<string | null>(null);
  const own = planIncludes(plan, "agency");
  // Someone who only works on an agency's team opens on its clients, not on an offer to buy a plan.
  const account = picked ?? (own ? "" : (clientTeams?.[0]?.ownerId ?? ""));

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="$ ./clients"
        title="Clients"
        description="Every client you look after, with those who most need help first. Group your sites by client, and send each one a report with their name on it."
      />
      <AccountSelect teams={clientTeams ?? []} account={account} onPick={setPicked} />
      {own || account ? (
        <ClientsPanel key={account} token={accessToken} account={account} />
      ) : clientTeams === undefined ? (
        <Skeleton className="h-48 w-full rounded-xl" />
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
