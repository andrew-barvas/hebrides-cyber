"use client";

// /dashboard/notices — the alerts we've sent this person, in one list (PL-13).
import Link from "next/link";
import NoticeList from "@/components/NoticeList";
import { PageHeader } from "@/components/ui/page-header";

export default function NoticesPage() {
  return (
    <div className="space-y-6">
      <PageHeader
        title="Notices"
        description={
          <>
            Alerts we&apos;ve sent you in the last 90 days. Reports and regular summaries aren&apos;t listed.{" "}
            <Link href="/dashboard/alerts" className="text-neon hover:underline">
              Choose what we send
            </Link>
          </>
        }
      />
      <NoticeList />
    </div>
  );
}
