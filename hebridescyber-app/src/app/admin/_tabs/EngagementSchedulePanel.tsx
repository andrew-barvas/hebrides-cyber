"use client";

// Every test and retest ahead, across all customers, and what to sort out first
// (/api/admin/engagement-schedule). It warns; it never stops anyone booking.
import { useCallback, useEffect, useState } from "react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import type { ScheduleEntry } from "@/lib/engagementSchedule";
import { formatWhen, STATE_LABEL } from "@/lib/engagementStatus";
import { apiFetch } from "../_shared";

const monthOf = (e: ScheduleEntry) => (e.start ? new Date(e.start).toLocaleDateString("en-GB", { month: "long", year: "numeric" }) : "No date yet");
const plural = (n: number, one: string) => `${n} ${one}${n === 1 ? "" : "s"}`;

export default function EngagementSchedulePanel({ token, onOpen }: { token: string; onOpen: (engagementId: string) => void }) {
  const [entries, setEntries] = useState<ScheduleEntry[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setEntries((await apiFetch<{ entries: ScheduleEntry[] }>("/api/admin/engagement-schedule", token)).entries);
      setError(null);
    } catch (e) {
      // An old list would look up to date.
      setEntries(null);
      setError((e as Error).message);
    }
  }, [token]);
  useEffect(() => {
    void load();
  }, [load]);

  const tests = entries?.filter((e) => e.kind === "test").length ?? 0;
  const retests = (entries?.length ?? 0) - tests;
  const toSort = entries?.filter((e) => e.issues.length > 0).length ?? 0;
  const months = [...new Set((entries ?? []).map(monthOf))];
  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>What&apos;s coming up</CardTitle>
          <CardDescription>
            {!entries
              ? "Every test and retest still to be done."
              : entries.length === 0
                ? "No tests or retests are waiting."
                : `${plural(tests, "test")} and ${plural(retests, "retest")} ahead. ${toSort === 0 ? "Nothing needs sorting out." : `${toSort} ${toSort === 1 ? "needs" : "need"} something sorting out.`}`}
          </CardDescription>
        </div>
        <Button size="sm" variant="ghost" onClick={() => void load()}>
          Refresh the dates
        </Button>
      </CardHeader>
      {error && <Alert variant="danger" role="alert">Couldn&apos;t load what&apos;s coming up: {error}</Alert>}
      <div className="space-y-4">
        {months.map((month) => (
          <section key={month} className="space-y-2">
            <h3 className="text-sm font-medium text-cybermuted">{month}</h3>
            <ul className="divide-y divide-cyberborder text-sm">
              {entries!.filter((e) => monthOf(e) === month).map((e) => (
                <li key={e.key} className="flex flex-wrap items-start justify-between gap-2 py-2">
                  <div className="min-w-0 space-y-0.5">
                    <p className="break-words font-medium">
                      {e.kind === "retest" ? "Retest: " : ""}
                      {e.reference}
                      {e.customer ? `, ${e.customer}` : ""}
                    </p>
                    <p className="text-cybermuted">
                      {e.start ? `${formatWhen(e.start)}${e.end ? ` to ${formatWhen(e.end)}` : ""}` : "No date"}
                      {e.kind === "test" ? ` · ${STATE_LABEL[e.state].title}` : ""}
                      {e.paused ? " · Paused" : ""}
                      {e.testers.length > 0 ? ` · ${e.testers.join(", ")}` : ""}
                    </p>
                    {e.issues.map((issue) => (
                      <p key={issue} className="text-warning">
                        {issue}
                      </p>
                    ))}
                  </div>
                  <Button size="sm" variant="secondary" aria-label={`Open ${e.reference}${e.kind === "retest" ? ", for its retest" : ""}`} onClick={() => onOpen(e.engagementId)}>
                    Open
                  </Button>
                </li>
              ))}
            </ul>
          </section>
        ))}
      </div>
    </Card>
  );
}
