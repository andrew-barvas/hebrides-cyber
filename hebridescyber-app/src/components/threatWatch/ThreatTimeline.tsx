"use client";

// "How it went" on a threat's page (docs/THREAT-WATCH.md §3.6): the measured
// times for this account, and each affected asset's dates. Shown once the
// threat has affected something. History, not a promise (OT-75).

import { useEffect, useState } from "react";
import { Card, CardTitle } from "@/components/ui/card";
import { durationText, FIX_STATE_LABELS, WITHIN_LABELS } from "@/lib/threatWatch/timeline";
import type { ThreatReportItem } from "@/lib/threatWatch/tracker";
import { cn } from "@/lib/utils";

const dayFormat = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
const day = (iso: string | null) => (iso && !Number.isNaN(Date.parse(iso)) ? dayFormat.format(new Date(iso)) : "–");
const COLUMNS = ["Asset", "Found", "Alerted", "Patched", "Confirmed", "Now", "Within 14 days"] as const;

export function ThreatTimeline({ token, slug, account }: { token: string; slug: string; account?: string }) {
  const [report, setReport] = useState<ThreatReportItem | null>(null);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const res = await fetch(`/api/threats/${encodeURIComponent(slug)}/timeline${account ? `?account=${encodeURIComponent(account)}` : ""}`, { headers: { Authorization: `Bearer ${token}` } });
        const body = (await res.json().catch(() => ({}))) as { report?: ThreatReportItem | null };
        if (cancelled) return;
        setReport(res.ok ? (body.report ?? null) : null);
        // 403 is a plan without this section, which "Am I affected?" already explains.
        setFailed(!res.ok && res.status !== 403);
      } catch {
        if (!cancelled) setFailed(true);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [token, slug, account]);

  if (failed) {
    return (
      <Card className="space-y-2">
        <CardTitle>How it went</CardTitle>
        <p className="text-sm text-cybermuted">We couldn&apos;t load your times for this threat. Reload the page to try again.</p>
      </Card>
    );
  }
  if (!report) return null;

  const m = report.metrics;
  const facts: Array<[string, string]> = [
    [report.dates.kevDateAdded ? "From CISA listing it to our first alert" : "From us publishing it to our first alert", m.timeToAlertMs === null ? "No alert sent" : m.timeToAlertMs === 0 ? "Alerted first" : durationText(m.timeToAlertMs)],
    ["From our alert to a confirmed fix, typically", m.medianTimeToFixMs === null ? "None confirmed yet" : durationText(m.medianTimeToFixMs)],
    ["Confirmed fixed", `${m.fixed} of ${m.total}`],
    ["Fixed within 14 days of us finding it", `${m.within14} of ${m.total}`],
  ];
  const others = [
    m.patchedUnconfirmed > 0 && `${m.patchedUnconfirmed} patched but not yet confirmed`,
    m.accepted > 0 && `${m.accepted} with the risk accepted, which isn't a fix`,
    m.gone > 0 && `${m.gone} no longer seen, not confirmed fixed`,
    m.open > 0 && `${m.open} not fixed`,
  ].filter(Boolean);
  const cell = "block min-w-0 wrap-anywhere sm:table-cell sm:px-3 sm:py-2 before:block before:font-mono before:text-[11px] before:uppercase before:tracking-wide before:text-cybermuted before:content-[attr(data-label)] sm:before:hidden";

  return (
    <Card className="space-y-4">
      <CardTitle>How it went</CardTitle>
      <dl className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        {facts.map(([label, value]) => (
          <div key={label} className="flex flex-col justify-between rounded-md border border-cyberborder px-3 py-2">
            <dt className="text-xs text-cybermuted">{label}</dt>
            <dd className="text-lg font-semibold text-cybertext">{value}</dd>
          </div>
        ))}
      </dl>
      {others.length > 0 && <p className="text-sm text-cybermuted">Also: {others.join("; ")}.</p>}
      <table className="block w-full text-left text-sm sm:table">
        <caption className="sr-only">When each affected asset was found, patched and confirmed</caption>
        <thead className="hidden border-b border-cyberborder font-mono text-xs uppercase tracking-wide text-cybermuted sm:table-header-group">
          <tr>
            {COLUMNS.map((h) => (
              <th key={h} scope="col" className="px-3 py-2 font-normal">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="block sm:table-row-group">
          {report.assets.map((a) => {
            const values = [a.label, day(a.timeline.openedAt), day(a.timeline.alertedAt), day(a.timeline.patchedAt), day(a.timeline.verifiedAt), FIX_STATE_LABELS[a.timeline.state], WITHIN_LABELS[a.timeline.within14]];
            return (
              <tr key={a.exposureId} className="grid grid-cols-2 gap-x-4 gap-y-2 border-b border-cyberborder py-3 text-cybertext sm:table-row sm:py-0">
                {values.map((v, i) => (
                  <td key={COLUMNS[i]} className={cn(cell, i === 0 && "col-span-2 font-medium sm:font-normal")} data-label={COLUMNS[i]}>
                    {v}
                  </td>
                ))}
              </tr>
            );
          })}
        </tbody>
      </table>
      <p className="text-xs text-cybermuted">These are measured times, not a promise about the next threat. Cyber Essentials counts its 14 days from the vendor&apos;s release, which may be earlier than the day we found it.</p>
    </Card>
  );
}
