"use client";

import SiteHistory from "@/components/SiteHistory";
import { useAppSession } from "@/components/app-shell/AppShell";
import { PageHeader } from "@/components/ui/page-header";

export default function AssetChangesPage() {
  const { accessToken } = useAppSession();
  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="$ ./assets --changes"
        title="Changes"
        description="What changed on your sites between scans: hostnames, certificates, DNS, software and open ports."
      />
      <SiteHistory token={accessToken} />
    </div>
  );
}
