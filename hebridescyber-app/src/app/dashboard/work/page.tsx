"use client";

import { useAppSession } from "@/components/app-shell/AppShell";
import { PageHeader } from "@/components/ui/page-header";
import WorkList from "@/components/WorkList";

export default function WorkPage() {
  const { accessToken } = useAppSession();
  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="$ ./work"
        title="Work list"
        description="Everything to fix, in one order: scan findings, threats and penetration-test findings. Give each to someone, open a ticket, and say when it's fixed. It leaves the list once we've checked."
      />
      <WorkList token={accessToken} />
    </div>
  );
}
