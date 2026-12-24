"use client";

import { Suspense } from "react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import FindingsBoard from "@/components/FindingsBoard";
import { useAppSession } from "@/components/app-shell/AppShell";
import { Button } from "@/components/ui/button";
import { PageHeader } from "@/components/ui/page-header";

// ?account=<owner id> opens a team owner's board, as the list view does.
function Board({ token }: { token: string | null }) {
  const params = useSearchParams();
  return <FindingsBoard token={token} account={params?.get("account") ?? ""} />;
}

export default function FindingsBoardPage() {
  const { accessToken } = useAppSession();

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="$ ./findings --board"
        title="Findings board"
        description="Your findings in columns by status: open, in progress, mitigated, awaiting validation, closed without a fix, and resolved by a scan."
        actions={
          <Button asChild variant="secondary" size="sm">
            <Link href="/dashboard/findings">List view</Link>
          </Button>
        }
      />
      <Suspense fallback={null}>
        <Board token={accessToken} />
      </Suspense>
    </div>
  );
}
