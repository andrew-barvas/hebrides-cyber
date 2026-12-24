"use client";

// The reports we owe Lookout customers, soonest first (lookoutReportDue.ts).
import { useEffect, useState } from "react";
import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import type { DueReport } from "@/lib/lookoutReportDue";
import { cn } from "@/lib/utils";
import { apiFetch } from "../_shared";

const PLAN = { lookout_essentials: "Essentials, every quarter", lookout_assured: "Assured, every month" } as const;
const days = (n: number) => `${n} day${n === 1 ? "" : "s"}`;
const when = (n: number) => (n < 0 ? `${days(-n)} late` : n === 0 ? "Due today" : `Due in ${days(n)}`);

/** `reloadKey` changes when a report is published or created. */
export function LookoutReportsDue({ token, reloadKey, onPick }: { token: string; reloadKey: unknown; onPick: (customer: string) => void }) {
  const [due, setDue] = useState<DueReport[] | null>(null);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    let gone = false;
    apiFetch<{ due: DueReport[] }>("/api/admin/lookout/reports-due", token).then(
      (r) => !gone && (setDue(r.due), setFailed(false)),
      () => !gone && setFailed(true)
    );
    return () => {
      gone = true;
    };
  }, [token, reloadKey]);

  return (
    <Card>
      <CardHeader className="mb-2">
        <CardTitle>Reports to write</CardTitle>
        <CardDescription>Counted from the last published report, or from when the subscription began.</CardDescription>
      </CardHeader>
      {failed ? (
        <p role="alert" className="text-sm text-danger">We couldn&apos;t check which reports are due.</p>
      ) : !due ? (
        <p className="text-sm text-cybermuted">Loading…</p>
      ) : due.length === 0 ? (
        <p className="text-sm text-cybermuted">No active Lookout customers.</p>
      ) : (
        <ul className="divide-y divide-cyberborder text-sm">
          {due.map((r) => (
            <li key={r.customer} className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 py-2">
              <div className="min-w-0">
                <button type="button" onClick={() => onPick(r.email ?? r.customer)} className="min-h-6 text-left font-medium text-neon wrap-anywhere hover:underline max-md:min-h-11">
                  {r.email ?? r.customer}
                </button>
                <p className="text-xs text-cybermuted">
                  {PLAN[r.plan]}. {r.firstReport ? "First report. " : ""}
                  {r.draftStarted ? "Draft started." : "No draft yet."}
                </p>
              </div>
              <p className={cn("text-cybertext", r.daysLeft < 0 ? "text-danger" : r.daysLeft <= 10 && "text-warning")}>
                {when(r.daysLeft)} <span className="text-xs text-cybermuted">({r.dueOn})</span>
              </p>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}
