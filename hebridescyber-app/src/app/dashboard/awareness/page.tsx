"use client";

import { AwarenessDashboard } from "@/components/phishing/AwarenessDashboard";
import { useAppSession } from "@/components/app-shell/AppShell";
import { PageHeader } from "@/components/ui/page-header";

export default function AwarenessPage() {
  const { accessToken, plan } = useAppSession();
  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="$ ./awareness"
        title="Phishing awareness"
        description="Practice phishing emails for your own staff, the short courses that follow them, and a record of who has done their training."
      />
      <AwarenessDashboard token={accessToken} plan={plan} />
    </div>
  );
}
