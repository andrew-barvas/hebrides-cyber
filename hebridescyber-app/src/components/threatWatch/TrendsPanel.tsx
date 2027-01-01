"use client";

// Threat Watch trends by month (docs/THREAT-WATCH.md §3.8): how many
// exposures opened and how many were settled, the confirmed fixes made within
// their deadline, the median time to fix, and how many exposures were open and Exposed at each month's end. Only confirmed fixes
// count: an accepted risk, a "not affected" statement or a mitigation is never
// a fix. A history that can't be read says so rather than showing zeros.

import { useEffect, useState } from "react";
import { TrendingUp } from "lucide-react";
import { ColumnChart } from "@/components/charts/ColumnChart";
import type { ChartPart } from "@/components/charts/tones";
import { Card, CardTitle } from "@/components/ui/card";
import { balanceText, fixTimeText, type TrendMonth } from "@/lib/threatWatch/trends";
import { callApi, withAccount } from "./api";

const OPEN_PARTS: readonly ChartPart[] = [{ key: "open", label: "Open and Exposed", tone: "danger" }];
const FIX_PARTS: readonly ChartPart[] = [
  { key: "late", label: "After the deadline", tone: "warning" },
  { key: "inTime", label: "Within the deadline", tone: "good" },
];
const monthName = (m: string) => new Date(`${m}-01T00:00:00Z`).toLocaleDateString("en-GB", { month: "short", year: "numeric", timeZone: "UTC" });

const columnName = (m: TrendMonth) => `${monthName(m.month)}${m.partial ? " so far" : ""}`;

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
  const lastFull = state.kind === "ready" ? state.trends.filter((m) => !m.partial).at(-1) : undefined;
  return (
    <Card className="space-y-3">
      <div className="flex items-center gap-2">
        <TrendingUp className="size-4 text-cybermuted" aria-hidden="true" />
        <CardTitle>Trends</CardTitle>
      </div>
      <p className="text-sm text-cybermuted">Only fixes we confirmed count. Accepted risks, &quot;not affected&quot; statements and mitigations are never counted as fixed. An accepted risk stays open.</p>
      {state.kind === "error" ? (
        <p className="text-sm text-warning">We couldn&apos;t read the history just now, so there are no trends to show. Reload the page to try again.</p>
      ) : (
        <>
        {lastFull && (
          <p className="text-sm text-cybertext">
            In {monthName(lastFull.month)}: {balanceText(lastFull)}
          </p>
        )}
        {state.trends.length > 1 && (
          // The table below has the same numbers, so neither chart needs its own.
          <div className="grid gap-6 sm:grid-cols-2">
            <ColumnChart
              title="Open and Exposed at month end"
              unit="Month"
              table={false}
              parts={OPEN_PARTS}
              columns={state.trends.map((m) => ({ key: m.month, label: columnName(m), values: { open: m.openExposedAtEnd } }))}
            />
            <ColumnChart
              title="Confirmed fixes"
              unit="Month"
              table={false}
              parts={FIX_PARTS}
              columns={state.trends.map((m) => ({ key: m.month, label: columnName(m), values: { inTime: m.fixedInTime, late: m.fixed - m.fixedInTime } }))}
            />
          </div>
        )}
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="text-xs text-cybermuted">
              <tr>
                <th scope="col" className="py-1 pr-3 font-medium">Month</th>
                <th scope="col" className="py-1 pr-3 font-medium">Opened</th>
                <th scope="col" className="py-1 pr-3 font-medium">Fixed (confirmed)</th>
                <th scope="col" className="py-1 pr-3 font-medium">No longer seen or not affected</th>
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
                  <td className="py-1 pr-3">{m.opened}</td>
                  <td className="py-1 pr-3">{m.fixed}</td>
                  <td className="py-1 pr-3">{m.settledOther}</td>
                  <td className="py-1 pr-3">{m.percentInTime === null ? "none fixed" : `${m.percentInTime}%`}</td>
                  <td className="py-1 pr-3">{fixTimeText(m.medianTimeToFixMs)}</td>
                  <td className="py-1">{m.openExposedAtEnd}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        </>
      )}
    </Card>
  );
}
