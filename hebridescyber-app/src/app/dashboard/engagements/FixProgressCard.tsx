"use client";

// How fixing is going across every penetration test, with the findings as a
// spreadsheet (/api/engagements/fix-progress). Nothing shows until there is a finding.
import { useEffect, useState } from "react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { StatCard } from "@/components/ui/stat-card";
import type { FixProgress } from "@/lib/engagementFixProgress";

const URL_PATH = "/api/engagements/fix-progress";
const SEVERITIES = ["critical", "high", "medium", "low"] as const;

export default function FixProgressCard({ accessToken }: { accessToken: string }) {
  const [data, setData] = useState<FixProgress | null>(null);
  const [failed, setFailed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(false);

  useEffect(() => {
    fetch(URL_PATH, { headers: { Authorization: `Bearer ${accessToken}` } })
      .then(async (r) => (r.ok ? ((await r.json()) as FixProgress) : Promise.reject()))
      .then(setData)
      .catch(() => setFailed(true));
  }, [accessToken]);

  async function download() {
    setBusy(true);
    setError(false);
    const r = await fetch(`${URL_PATH}?format=csv`, { headers: { Authorization: `Bearer ${accessToken}` } }).catch(() => null);
    if (r?.ok) {
      const href = URL.createObjectURL(await r.blob());
      const a = Object.assign(document.createElement("a"), { href, download: `test-findings-${new Date().toISOString().slice(0, 10)}.csv` });
      a.click();
      URL.revokeObjectURL(href);
    } else setError(true);
    setBusy(false);
  }

  if (failed) return <p className="mb-6 text-sm text-cybermuted">How fixing is going couldn&apos;t be loaded. Refresh to try again.</p>;
  if (!data || data.total === 0) return null;
  return (
    <Card className="mb-6">
      <CardHeader>
        <div>
          <CardTitle as="h2">How fixing is going</CardTitle>
          <CardDescription>
            {data.total} finding{data.total === 1 ? "" : "s"} across {data.tests} test{data.tests === 1 ? "" : "s"}. Fixed means a retest showed it.
          </CardDescription>
        </div>
      </CardHeader>
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <StatCard label="Still open" value={data.open} tone={data.overdue > 0 ? "danger" : "default"} hint={data.overdue > 0 ? `${data.overdue} past the date set` : undefined} />
        <StatCard label="Shown fixed" value={data.fixed} tone="brand" />
        <StatCard label="Risk accepted" value={data.accepted} />
        <StatCard
          label="Typical time to fix"
          value={data.medianDaysToFix === null ? "–" : `${data.medianDaysToFix} day${data.medianDaysToFix === 1 ? "" : "s"}`}
          hint={data.timedFrom === 0 ? "Nothing retested as fixed yet" : `From ${data.timedFrom} fixed finding${data.timedFrom === 1 ? "" : "s"}, up to its retest`}
        />
      </div>
      <table className="mt-4 w-full text-left text-sm">
        <caption className="sr-only">Findings by how serious they are</caption>
        <thead className="text-xs text-cybermuted">
          <tr>
            <th scope="col" className="py-1 font-medium">How serious</th>
            <th scope="col" className="py-1 font-medium">Open</th>
            <th scope="col" className="py-1 font-medium">Fixed</th>
            <th scope="col" className="py-1 font-medium">Accepted</th>
          </tr>
        </thead>
        <tbody>
          {SEVERITIES.map((s) => (
            <tr key={s} className="border-t border-cyberborder">
              <th scope="row" className="py-1 font-normal capitalize">{s}</th>
              <td>{data.bySeverity[s].open}</td>
              <td>{data.bySeverity[s].fixed}</td>
              <td>{data.bySeverity[s].accepted}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {error && (
        <Alert variant="danger" role="alert" className="mt-4">
          The spreadsheet couldn&apos;t be made. Try again.
        </Alert>
      )}
      <Button className="mt-4" variant="secondary" disabled={busy} onClick={() => void download()}>
        Download the findings (CSV)
      </Button>
    </Card>
  );
}
