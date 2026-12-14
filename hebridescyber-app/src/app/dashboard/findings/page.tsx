"use client";

import { Suspense } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import FindingsExplorer from "@/components/FindingsExplorer";
import { useAppSession } from "@/components/app-shell/AppShell";
import { Button } from "@/components/ui/button";
import { PageHeader } from "@/components/ui/page-header";

// ?sort=priority (the dashboard's "fix this first" link) opens on the ranked
// list; ?account=<owner id>&assignee=me (the assignment email's link) opens a
// team's findings filtered to what's assigned to you.
function Explorer({ token }: { token: string | null }) {
  const params = useSearchParams();
  return (
    <FindingsExplorer
      token={token}
      initialView={params?.get("sort") === "priority" ? "priority" : "grouped"}
      initialAccount={params?.get("account") ?? ""}
      initialAssignee={params?.get("assignee") ?? ""}
    />
  );
}

export default function FindingsPage() {
  const { accessToken } = useAppSession();

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="$ ./findings"
        title="Findings"
        description="Every open finding across all your sites. Rank them by what to fix first, filter, group by check, track each one's status and comments, and accept, mark as false positive or snooze many at once."
        actions={
          <Button asChild variant="secondary" size="sm">
            <Link href="/dashboard/findings/board">Board view</Link>
          </Button>
        }
      />
      <Suspense fallback={null}>
        <Explorer token={accessToken} />
      </Suspense>
    </div>
  );
}
