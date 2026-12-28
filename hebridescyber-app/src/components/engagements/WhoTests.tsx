"use client";

// Who is testing, for the customer (/api/engagements/<id>/testers, migration 171).
import type { ShownTester } from "@/lib/testers";
import { useEngagementPart } from "./useEngagementPart";

const day = (d: string) => new Date(d).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });

export function WhoTests({ engagementId, accessToken }: { engagementId: string; accessToken: string }) {
  const { data, failed } = useEngagementPart<{ testers: ShownTester[] }>(`/api/engagements/${engagementId}/testers`, accessToken);
  if (!data) return failed ? <p className="text-sm text-cybermuted">Who is testing couldn&apos;t be loaded. Refresh to try again.</p> : null;
  if (data.testers.length === 0) return <p className="text-sm text-cybermuted">Nobody has been named yet. We&apos;ll add them here before testing starts.</p>;
  return (
    <ul className="space-y-3 text-sm">
      {data.testers.map((t, i) => (
        <li key={i}>
          <p className="font-medium">
            {t.name}, <span className="font-normal">{t.role}</span>
          </p>
          <ul className="list-disc pl-5 text-cybermuted">
            {t.qualifications.map((q, j) => (
              <li key={j}>
                {q.title}, {q.awardedBy}. We checked the proof on {day(q.checkedOn!)}
                {q.expiresOn ? `, and it lasts until ${day(q.expiresOn)}` : ""}.
              </li>
            ))}
          </ul>
        </li>
      ))}
    </ul>
  );
}
