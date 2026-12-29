"use client";

// /dashboard/lookout/<id> — one Lookout report: the engineer's summary, then
// each finding in priority order with their note, the business impact and who
// should fix it, and where it stands today (ReportItemWork.tsx). "I've read this report" records the acknowledgement (it does
// not accept any risk). "Download PDF" gets the dated PDF with the estate
// gallery (/api/lookout/report-pdf), and "Download Word copy" the same report
// as a Word file; the gallery also shows below.
import { useEffect, useState } from "react";
import { LookalikeResponseKit } from "@/components/LookalikeResponseKit";
import { useParams } from "next/navigation";
import { useAppSession } from "@/components/app-shell/AppShell";
import { PageHeader } from "@/components/ui/page-header";
import { Button } from "@/components/ui/button";
import EstateScreenshots from "@/components/EstateScreenshots";
import type { ReportBreaches } from "@/lib/lookoutBreaches";
import ScoreTrend from "@/components/ScoreTrend";
import { formatChange, type ReportTrends } from "@/lib/reportTrends";
import { ThreatFixSection } from "@/components/threatWatch/ThreatFixSection";
import type { FixReport } from "@/lib/threatWatch/fixEvidence";
import type { LastReport } from "@/lib/lookoutLastReportText";
import { CheckedSection } from "./CheckedSection";
import { LastReportSection } from "./LastReportSection";
import { LOOKALIKES_NOT_LOOKED, type ReportChecked } from "@/lib/lookoutCheckedText";
import { ReportCopies, type ReportVersion } from "./ReportCopies";
import { ReportItemWork, ReportWorkSummary, useReportWork } from "./ReportItemWork";
import { countItemWork } from "@/lib/lookoutItemCounts";

type Report = { id: string; period_start: string; period_end: string; status: string; summary: string; published_at: string | null; acknowledged_at: string | null };
type Item = { id: string; host: string; severity: string; title: string; priority: number; analyst_note: string; business_impact: string; fix_owner: string };

type Lookalikes = { available: boolean; newInPeriod: Array<{ domain: string; targetDomain: string; how: string; spottedAt: string; standing?: string }>; totalKnown: number; notLooked?: true };

const FIX_OWNER_LABEL: Record<string, string> = { customer: "You", it_supplier: "Your IT supplier", hosting_provider: "Your hosting provider", unknown: "To be agreed" };

export default function LookoutReportPage() {
  const { accessToken } = useAppSession();
  const params = useParams<{ id: string }>();
  const [data, setData] = useState<{ report: Report; items: Item[]; galleryScanId?: string | null; lookalikes?: Lookalikes; breaches?: ReportBreaches; trends?: ReportTrends; threats?: FixReport; lastReport?: LastReport; checked?: ReportChecked; versions?: ReportVersion[]; keptVersion?: number | null } | null>(null);
  const [downloading, setDownloading] = useState<"pdf" | "docx" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [downloadError, setDownloadError] = useState<string | null>(null);
  const [ackError, setAckError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const work = useReportWork(params?.id, accessToken);

  useEffect(() => {
    if (!accessToken || !params?.id) return;
    fetch(`/api/lookout/reports/${params.id}`, { headers: { Authorization: `Bearer ${accessToken}` } })
      .then(async (r) => (r.ok ? r.json() : Promise.reject(new Error(r.status === 404 ? "Report not found." : "Couldn't load this report."))))
      .then(setData)
      .catch((e) => setError((e as Error).message));
  }, [accessToken, params]);

  async function acknowledge() {
    if (!accessToken || !data) return;
    setBusy(true);
    setAckError(null);
    const res = await fetch(`/api/lookout/reports/${data.report.id}`, {
      method: "POST",
      headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ action: "acknowledge", version: data.keptVersion ?? null }),
    });
    setBusy(false);
    if (res.ok) {
      const body = (await res.json()) as { acknowledged_at?: string };
      setData({ ...data, report: { ...data.report, status: "acknowledged", acknowledged_at: body.acknowledged_at ?? new Date().toISOString() } });
    } else setAckError(res.status === 409 ? "This report has been updated since you opened it. Reload the page to read the latest version." : "Couldn't record that. Please try again.");
  }

  async function download(kind: "pdf" | "docx") {
    if (!accessToken || !data) return;
    setDownloading(kind);
    setDownloadError(null);
    try {
      const res = await fetch(`/api/lookout/report-${kind}?id=${encodeURIComponent(data.report.id)}`, { headers: { Authorization: `Bearer ${accessToken}` } });
      if (!res.ok) throw new Error(res.status === 429 ? "You've downloaded a lot of reports. Try again in a little while." : `Couldn't produce the ${kind === "pdf" ? "PDF" : "Word file"}. Please try again.`);
      const url = URL.createObjectURL(await res.blob());
      const link = document.createElement("a");
      link.href = url;
      link.download = `lookout-report-${data.report.period_end}.${kind}`;
      link.click();
      URL.revokeObjectURL(url);
    } catch (e) {
      // The report stays on the page: only the download failed.
      setDownloadError((e as Error).message);
    } finally {
      setDownloading(null);
    }
  }

  if (error) return <p role="alert" className="text-sm text-danger">{error}</p>;
  if (!data) return <p className="text-sm text-cybermuted">Loading…</p>;
  const { report, items } = data;
  const now = work.data && work.data !== "error" ? work.data.items : [];

  return (
    <article className="space-y-6">
      <PageHeader title={`Lookout report: ${report.period_start} to ${report.period_end}`} description={report.published_at ? `Published ${new Date(report.published_at).toLocaleDateString("en-GB")}` : undefined} />
      <div className="flex flex-wrap gap-2 print:hidden">
        <Button variant="secondary" size="sm" onClick={() => download("pdf")} disabled={downloading !== null}>
          {downloading === "pdf" ? "Preparing PDF…" : "Download PDF"}
        </Button>
        <Button variant="secondary" size="sm" onClick={() => download("docx")} disabled={downloading !== null}>
          {downloading === "docx" ? "Preparing Word copy…" : "Download Word copy"}
        </Button>
        {downloadError && <p role="alert" className="w-full text-sm text-danger">{downloadError}</p>}
      </div>
      {report.summary && <p className="whitespace-pre-line text-cybertext">{report.summary}</p>}
      {data.trends?.available && (
        <section aria-labelledby="trend-heading" className="space-y-3 rounded-lg border border-cyberborder bg-cyberpanel p-4">
          <h2 id="trend-heading" className="font-semibold text-cybertext">Your security score over this period</h2>
          {data.trends.average.length >= 2 && <ScoreTrend points={data.trends.average.map((p) => ({ date: p.at, score: p.score }))} />}
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left text-xs uppercase text-cybermuted">
                <th className="py-1 pr-2 font-normal">Site</th>
                <th className="py-1 pr-2 font-normal">Start</th>
                <th className="py-1 pr-2 font-normal">End</th>
                <th className="py-1 font-normal">Change</th>
              </tr>
            </thead>
            <tbody>
              {data.trends.sites.map((s) => (
                <tr key={s.host} className="border-t border-cyberborder">
                  <td className="break-all py-1 pr-2 text-cybertext">{s.host}</td>
                  <td className="py-1 pr-2 text-cybertext/80">{s.start ?? "—"}</td>
                  <td className="py-1 pr-2 font-semibold text-cybertext">{s.end ?? "—"}</td>
                  <td className={`py-1 ${s.change !== null && s.change < 0 ? "text-danger" : "text-cybertext/80"}`}>{formatChange(s.change)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="text-xs text-cybermuted">{data.trends.sites.length > 1 ? "The chart is the average across your sites, week by week. " : ""}A site&apos;s score is from its latest scan.</p>
        </section>
      )}
      <ReportWorkSummary work={work} counts={countItemWork(now)} />
      <ol className="space-y-4">
        {items.map((i) => (
          <li key={i.id} className="rounded-lg border border-cyberborder bg-cyberpanel p-4">
            <p className="font-semibold text-cybertext">
              <span className="mr-2 font-mono text-[11px] uppercase text-cybermuted">
                {i.priority}. {i.severity}
              </span>
              {i.title}
            </p>
            <p className="break-all text-xs text-cybermuted">{i.host}</p>
            {i.analyst_note && <p className="mt-2 whitespace-pre-line text-sm text-cybertext/90">{i.analyst_note}</p>}
            {i.business_impact && <p className="mt-2 text-sm text-cybertext/80"><strong>Why it matters:</strong> {i.business_impact}</p>}
            <p className="mt-1 text-xs text-cybermuted">Who fixes it: {FIX_OWNER_LABEL[i.fix_owner] ?? "To be agreed"}</p>
            {accessToken && now.filter((w) => w.itemId === i.id).map((w) => <ReportItemWork key={w.itemId} title={i.title} item={w} work={work} token={accessToken} />)}
          </li>
        ))}
      </ol>
      <LastReportSection last={data.lastReport} />
      <CheckedSection checked={data.checked} />
      {data.lookalikes?.available && (
        <section aria-labelledby="lookalikes-heading" className="space-y-2 rounded-lg border border-cyberborder bg-cyberpanel p-4">
          <h2 id="lookalikes-heading" className="font-semibold text-cybertext">Lookalike domains</h2>
          {data.lookalikes.newInPeriod.length === 0 ? (
            <p className="text-sm text-cybermuted">
              {data.lookalikes.notLooked ? LOOKALIKES_NOT_LOOKED : `No new lookalike domains of yours were spotted this period${data.lookalikes.totalKnown ? ` (${data.lookalikes.totalKnown} known from before)` : ""}.`}
            </p>
          ) : (
            <>
              <p className="text-sm text-cybertext/80">
                Registered domains one character away from yours, with a certificate already issued: a common setup for phishing your customers or staff. They may be unrelated to you; it&apos;s worth checking who owns them.
              </p>
              <ul className="space-y-1 text-sm">
                {data.lookalikes.newInPeriod.map((l) => (
                  <li key={l.domain} className="break-all">
                    <details>
                      <summary className="cursor-pointer">
                        <span className="font-mono text-cybertext">{l.domain}</span>{" "}
                        <span className="text-cybermuted">
                          looks like {l.targetDomain}, {l.how}, spotted {new Date(l.spottedAt).toLocaleDateString("en-GB")}
                          {l.standing && `. ${l.standing}`}
                        </span>{" "}
                        <span className="text-xs text-neon">What to do</span>
                      </summary>
                      <div className="mt-2 break-normal">
                        <LookalikeResponseKit domain={l.domain} targetDomain={l.targetDomain} how={l.how} spottedAt={l.spottedAt} />
                      </div>
                    </details>
                  </li>
                ))}
              </ul>
            </>
          )}
        </section>
      )}
      <ThreatFixSection report={data.threats} />
      {data.breaches?.available && (
        <section aria-labelledby="breaches-heading" className="space-y-2 rounded-lg border border-cyberborder bg-cyberpanel p-4">
          <h2 id="breaches-heading" className="font-semibold text-cybertext">Email addresses in known data breaches</h2>
          <p className="text-sm text-cybertext/80">
            From the Have I Been Pwned breach database. Anyone affected should change that password, and anywhere it was reused, and turn on multi-factor sign-in. We never see or store the addresses themselves.
          </p>
          <ul className="space-y-2 text-sm">
            {data.breaches.sites.map((s) => (
              <li key={s.host} className="break-words">
                <span className="font-mono text-cybertext">{s.host}</span>{" "}
                {s.status === "not_verified" ? (
                  <span className="text-cybermuted">not enabled yet: the domain needs verifying with Have I Been Pwned. Your engineer can arrange this.</span>
                ) : s.breaches.length === 0 ? (
                  <span className="text-cybermuted">no addresses found in known breaches.</span>
                ) : (
                  <>
                    <span className="text-cybertext/80">
                      {s.affectedAliasCount} address{s.affectedAliasCount === 1 ? "" : "es"} found in:
                    </span>
                    <ul className="mt-1 list-disc pl-5 text-cybermuted">
                      {s.breaches.map((b) => (
                        <li key={b.name}>
                          {b.title}
                          {b.breachDate ? ` (${b.breachDate})` : ""}: {b.affectedAliasCount} address{b.affectedAliasCount === 1 ? "" : "es"}
                          {b.dataClasses.length ? `; ${b.dataClasses.slice(0, 5).join(", ")}` : ""}
                        </li>
                      ))}
                    </ul>
                  </>
                )}
              </li>
            ))}
          </ul>
        </section>
      )}
      {data.galleryScanId && accessToken && <EstateScreenshots scanId={data.galleryScanId} token={accessToken} />}
      {accessToken && <ReportCopies reportId={report.id} token={accessToken} versions={data.versions ?? []} />}
      <div className="print:hidden">
        {report.status === "acknowledged" ? (
          <p className="text-sm text-cybermuted">You marked this report as read on {new Date(report.acknowledged_at!).toLocaleDateString("en-GB")}.</p>
        ) : (
          <Button onClick={acknowledge} disabled={busy}>
            {busy ? "Saving…" : "I've read this report"}
          </Button>
        )}
        {ackError && (
          <p role="alert" className="mt-2 text-sm text-danger">
            {ackError}
          </p>
        )}
        <p className="mt-2 text-xs text-cybermuted">Marking it as read tells your engineer you&apos;ve seen it. It doesn&apos;t mean you accept any of the risks it describes.</p>
      </div>
    </article>
  );
}
