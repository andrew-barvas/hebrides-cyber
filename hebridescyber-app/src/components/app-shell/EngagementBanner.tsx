"use client";

// The way to an engagement's "Stop testing" button from any page (EX-11): a
// menu link for anyone with an engagement, and a banner while testing is
// authorised or under way. Not tied to a plan or a flag. When we can't tell,
// the link shows: a fault must never hide the way to stop a test.
import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { Alert } from "@/components/ui/alert";
import type { EngagementSummary } from "@/lib/engagements";

const LIST = "/dashboard/engagements";

/** Null until known; "unknown" when the list couldn't be read. */
export type Engagements = EngagementSummary[] | "unknown" | null;

export function useEngagements(token: string | undefined, pathname: string): Engagements {
  const [engagements, setEngagements] = useState<Engagements>(null);
  // Nearly everyone has none, so they are asked about once, not on every page.
  const noneFor = useRef<string | null>(null);
  useEffect(() => {
    if (!token || noneFor.current === token) return;
    let cancelled = false;
    fetch("/api/engagements", { headers: { Authorization: `Bearer ${token}` } })
      .then(async (r) => (r.ok ? ((await r.json()) as { engagements: EngagementSummary[] }).engagements : Promise.reject(new Error("not read"))))
      .then((rows) => {
        if (cancelled) return;
        noneFor.current = rows.length === 0 ? token : null;
        setEngagements(rows);
      })
      .catch(() => {
        if (!cancelled) setEngagements((known) => (Array.isArray(known) ? known : "unknown"));
      });
    return () => {
      cancelled = true;
    };
  }, [token, pathname]);
  return engagements;
}

export const showTestingLink = (engagements: Engagements): boolean => engagements === "unknown" || Boolean(engagements?.length);

export function EngagementBanner({ engagements, pathname }: { engagements: Engagements; pathname: string }) {
  if (!Array.isArray(engagements)) return null;
  const open = engagements.filter((e) => e.state === "authorised" || e.state === "in_window");
  if (open.length === 0 || pathname === LIST || pathname.startsWith(`${LIST}/`)) return null;
  const one = open.length === 1;
  return (
    <Alert variant="warning" title={one ? `Security testing is authorised (${open[0].reference})` : `${open.length} security tests are authorised`} className="mb-6 print:hidden">
      We may be testing your systems during the agreed times. If anything looks wrong, you can stop it at once.{" "}
      <Link href={one ? `${LIST}/${open[0].id}` : LIST} className="font-semibold underline">
        {one ? "Go to the stop button" : "Go to the stop buttons"}
      </Link>
    </Alert>
  );
}
