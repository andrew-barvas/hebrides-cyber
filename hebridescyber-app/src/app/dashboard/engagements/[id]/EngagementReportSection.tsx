"use client";

// The engagement report on the customer's engagement page, once it is published
// (GET /api/engagements/<id>/report): the executive summary, the findings with
// their outcome and retest status, the PDF, and "I've read this report".
// Nothing shows before then. Acknowledging records that they've read it; it
// isn't acceptance of any risk.
import { useCallback, useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { OUTCOME_LABEL, RETEST_LABEL } from "@/lib/engagementReportRules";

type Report = { id: string; status: "published" | "acknowledged"; summary: string; published_at: string | null; acknowledged_at: string | null };
type Item = { id: string; host: string; severity: string; title: string; priority: number; outcome: string; retest_status: string; business_impact: string };

const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;

export default function EngagementReportSection({ engagementId, accessToken, onLoaded }: { engagementId: string; accessToken: string; onLoaded?: (published: boolean) => void }) {
  const [data, setData] = useState<{ report: Report; items: Item[] } | null>(null);
  const [failed, setFailed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    const r = await fetch(`/api/engagements/${engagementId}/report`, { headers: { Authorization: `Bearer ${accessToken}` } }).catch(() => null);
    if (r?.ok) setData((await r.json()) as { report: Report; items: Item[] });
    else setFailed(r?.status !== 404);
    onLoaded?.(r?.ok === true);
  }, [engagementId, accessToken, onLoaded]);

  useEffect(() => {
    void load();
  }, [load]);

  async function acknowledge() {
    setBusy(true);
    setError(null);
    const r = await fetch(`/api/engagements/${engagementId}/report`, {
      method: "POST",
      headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ action: "acknowledge" }),
    }).catch(() => null);
    setBusy(false);
    if (r?.ok) {
      const { report } = (await r.json()) as { report: Report };
      setData((d) => (d ? { ...d, report: { ...d.report, ...report } } : d));
    } else setError("That didn't go through. Try again.");
  }

  async function download() {
    setBusy(true);
    setError(null);
    const r = await fetch(`/api/engagements/${engagementId}/report-pdf`, { headers: { Authorization: `Bearer ${accessToken}` } }).catch(() => null);
    setBusy(false);
    if (!r?.ok) return setError("The PDF couldn't be produced. Try again in a minute.");
    const name = /filename="([^"]+)"/.exec(r.headers.get("Content-Disposition") ?? "")?.[1] ?? "security-testing-report.pdf";
    const url = URL.createObjectURL(await r.blob());
    const link = document.createElement("a");
    link.href = url;
    link.download = name;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 60_000);
  }

  if (!data) return failed ? <p className="mt-6 text-sm text-cybermuted">Your report couldn&apos;t be loaded. Refresh to try again.</p> : null;
  const { report, items } = data;
  const counts = SEVERITIES.map((s) => [s, items.filter((i) => i.severity === s).length] as const).filter(([, n]) => n > 0);
  const paragraphs = report.summary
    .split(/\r?\n\s*\r?\n/)
    .map((p) => p.trim())
    .filter(Boolean);

  return (
    <Card className="mt-6">
      <CardHeader>
        <div>
          <CardTitle as="h2">Your security testing report</CardTitle>
          {report.published_at && <CardDescription>Published {report.published_at.slice(0, 10)}</CardDescription>}
        </div>
      </CardHeader>

      <div className="space-y-2 text-sm">
        {paragraphs.map((p, i) => (
          <p key={i} className="whitespace-pre-line">
            {p}
          </p>
        ))}
      </div>

      <p className="mt-3 text-sm font-medium">{counts.length ? counts.map(([s, n]) => `${n} ${s}`).join(" · ") : "No findings were recorded."}</p>

      {items.length > 0 && (
        <ol className="mt-3 space-y-2">
          {items.map((it) => (
            <li key={it.id} className="rounded-md border border-cyberborder p-3 text-sm">
              <p className="break-words font-medium">
                <span className="mr-2 text-xs uppercase text-cybermuted">{it.severity}</span>
                {it.title}
              </p>
              <p className="break-all text-xs text-cybermuted">{it.host}</p>
              <p className="mt-1 text-xs">
                {OUTCOME_LABEL[it.outcome] ?? it.outcome} · {RETEST_LABEL[it.retest_status] ?? it.retest_status}
              </p>
              {it.business_impact && <p className="mt-1 text-xs text-cybermuted">{it.business_impact}</p>}
            </li>
          ))}
        </ol>
      )}

      {error && (
        <p role="alert" className="mt-3 text-sm text-danger">
          {error}
        </p>
      )}

      <div className="mt-4 flex flex-wrap items-center gap-2">
        <Button variant="secondary" disabled={busy} onClick={() => void download()}>
          Download PDF
        </Button>
        {report.status === "published" ? (
          <Button disabled={busy} onClick={() => void acknowledge()}>
            I&apos;ve read this report
          </Button>
        ) : (
          <p className="text-sm text-cybermuted">You confirmed you&apos;ve read this report{report.acknowledged_at ? ` on ${report.acknowledged_at.slice(0, 10)}` : ""}.</p>
        )}
      </div>
      <p className="mt-2 text-xs text-cybermuted">Confirming you&apos;ve read it isn&apos;t acceptance of any risk.</p>
    </Card>
  );
}
