"use client";

// Threat Watch trends by month (docs/THREAT-WATCH.md §3.8): how many confirmed
// fixes were made within their deadline, the median time to fix, and how many
// exposures were open and Exposed at each month's end. Only confirmed fixes
// count: an accepted risk, a "not affected" statement or a mitigation is never
// a fix. A history that can't be read says so rather than showing zeros.

import { useEffect, useState } from "react";
import { TrendingUp } from "lucide-react";
import { Card, CardTitle } from "@/components/ui/card";
import { fixTimeText, type TrendMonth } from "@/lib/threatWatch/trends";
import { callApi, withAccount } from "./api";

const monthName = (m: string) => new Date(`${m}-01T00:00:00Z`).toLocaleDateString("en-GB", { month: "short", year: "numeric", timeZone: "UTC" });

export function TrendsPanel({ token, account }: { token: string; account?: string }) {
  const [state, setState] = useState<{ kind: "loading" } | { kind: "hidden" } | { kind: "error" } | { kind: "ready"; trends: TrendMonth[] }>({ kind: "loading" });
  useEffect(() => {
    let cancelled = false;
    callApi<{ trends: TrendMonth[] }>(token, withAccount("/api/threats/trends", account)).then((r) => {
      if (cancelled) return;
      // Below Pro there are no per-asset answers to trend.
      setState(r.ok ? { kind: "ready", trends: r.body.trends } : r.status === 403 ? { kind: "hidden" } : { kind: "error" });
    });
    return () => {
      cancelled = true;
    };
  }, [token, account]);
  if (state.kind === "loading" || state.kind === "hidden") return null;
  return (
    <Card className="space-y-3">
      <div className="flex items-center gap-2">
        <TrendingUp className="size-4 text-cybermuted" aria-hidden="true" />
        <CardTitle>Trends</CardTitle>
      </div>
      <p className="text-sm text-cybermuted">Only fixes we confirmed count. Accepted risks, &quot;not affected&quot; statements and mitigations are never counted as fixed.</p>
      {state.kind === "error" ? (
        <p className="text-sm text-warning">We couldn&apos;t read the history just now, so there are no trends to show. Reload the page to try again.</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="text-xs text-cybermuted">
              <tr>
                <th scope="col" className="py-1 pr-3 font-medium">Month</th>
                <th scope="col" className="py-1 pr-3 font-medium">Fixed (confirmed)</th>
                <th scope="col" className="py-1 pr-3 font-medium">Within deadline</th>
                <th scope="col" className="py-1 pr-3 font-medium">Median time to fix</th>
                <th scope="col" className="py-1 font-medium">Open and Exposed at month end</th>
              </tr>
            </thead>
            <tbody className="text-cybertext">
              {state.trends.map((m) => (
                <tr key={m.month} className="border-t border-cyberborder">
                  <th scope="row" className="py-1 pr-3 font-normal">
                    {monthName(m.month)}
                    {m.partial && <span className="text-xs text-cybermuted"> (so far)</span>}
                  </th>
                  <td className="py-1 pr-3">{m.fixed}</td>
                  <td className="py-1 pr-3">{m.percentInTime === null ? "none fixed" : `${m.percentInTime}%`}</td>
                  <td className="py-1 pr-3">{fixTimeText(m.medianTimeToFixMs)}</td>
                  <td className="py-1">{m.openExposedAtEnd}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}
