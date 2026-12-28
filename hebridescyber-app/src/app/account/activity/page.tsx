"use client";

import { Suspense } from "react";
import Link from "next/link";
import { ArrowLeft } from "lucide-react";
import { useSearchParams } from "next/navigation";
import { ActivityLog } from "@/components/ActivityLog";
import { useAppSession } from "@/components/app-shell/AppShell";
import { AccountPicker } from "@/components/threatWatch/AccountPicker";
import { PageHeader } from "@/components/ui/page-header";

/** Who may read another account's log, as activityLog.ts's mayReadActivity has it. */
const READERS = ["admin", "auditor"] as const;

function Activity() {
  const account = useSearchParams()?.get("account") ?? "";
  const { accessToken } = useAppSession();
  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Link href="/account" className="inline-flex min-h-6 items-center gap-1.5 text-sm text-neon hover:underline max-md:min-h-11">
          <ArrowLeft className="size-4" aria-hidden="true" />
          Account
        </Link>
        <AccountPicker token={accessToken} account={account} path="/account/activity" roles={READERS} />
      </div>
      <ActivityLog key={account} token={accessToken} account={account || undefined} />
    </>
  );
}

export default function ActivityPage() {
  return (
    <div className="space-y-6">
      <PageHeader eyebrow="$ ./account/activity" title="Activity log" description="Who changed what on this account, and when." />
      <Suspense fallback={null}>
        <Activity />
      </Suspense>
    </div>
  );
}
