"use client";

// The engagement report on the customer's engagement page, once it is published
// (GET /api/engagements/<id>/report): the executive summary, the findings with
// their outcome and retest status, the PDF, and "I've read this report".
// Nothing shows before then. Acknowledging records that they've read it; it
// isn't acceptance of any risk.
import { useCallback, useEffect, useState } from "react";
import FindingCves from "@/components/FindingCves";
import Screenshots from "@/components/Screenshots";
import { Button } from "@/components/ui/button";
import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { downloadFile } from "@/lib/downloadFile";
import { OUTCOME_LABEL, RELATED_CONTROLS_NOTE, RETEST_LABEL, controlsByFramework } from "@/lib/engagementReportRules";
import type { FindingThreat } from "@/lib/engagementThreats";
import { scannerResultsText, type ScannerResults } from "@/lib/ruleOut";
import type { Screenshot } from "@/lib/screenshotRules";
import type { Returned, Watch } from "@/lib/testFindingWatch";

type Report = { id: string; status: "published" | "acknowledged"; summary: string; published_at: string | null; acknowledged_at: string | null; updated_at?: string; scanner_results?: ScannerResults | null };
type Version = { version: number; sha256: string; published_at: string; content_deleted_at: string | null };
type Item = { id: string; host: string; severity: string; title: string; priority: number; outcome: string; retest_status: string; business_impact: string; control_refs?: Array<{ framework: string; framework_name: string; control: string }>; screenshots?: Screenshot[]; cve_ids?: string[]; threats?: FindingThreat[] | null };
/** Fixed findings a regular scan has seen since their retest. Null when that couldn't be read. */
type Loaded = { report: Report; items: Item[]; returned?: Record<string, Returned> | null };

const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;

const longDay = (iso: string) => new Date(iso).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });

/** What their own scans say now. Silence would read as "still fixed", so each case is said. */
function SinceRetest({ back, watch }: { back: Returned | undefined; watch: Watch | undefined }) {
  if (back) return <p className="mt-1 text-xs text-warning">Your regular scan has seen this since the retest, first on {longDay(back.at)}. It is back on your work list.</p>;
  const text =
    watch?.state === "not_seen" && watch.at
      ? `Your regular scan last looked for this on ${longDay(watch.at)}, and didn't see it.`
      : watch?.state === "not_looked"
        ? "We can't be sure that any of your scans since the retest has looked for this."
        : watch?.state === "unwatched"
          ? "Your regular scans can't look for this one, so we won't know if it comes back. After a big change to this system, ask us to check it again."
          : watch?.state === "still_reported"
            ? "Your regular scan still reports this, as it did before the retest. A scan can't see every kind of fix, so that doesn't mean the fix failed."
            : watch?.state === "set_aside"
              ? "Your regular scan reports this, and you've already decided what to do about it there."
              : null;
  return text ? <p className="mt-1 text-xs text-cybermuted">{text}</p> : null;
}

function RelatedControls({ refs }: { refs: NonNullable<Item["control_refs"]> }) {
  if (refs.length === 0) return null;
  return (
    <details className="mt-2 text-xs">
      <summary className="cursor-pointer py-1 text-cybermuted">Related controls ({refs.length})</summary>
      <p className="mt-1 text-cybermuted">{RELATED_CONTROLS_NOTE}</p>
      <dl className="mt-1 space-y-1">
        {controlsByFramework(refs).map((g) => (
          <div key={g.name}>
            <dt className="font-medium">{g.name}</dt>
            {g.controls.map((c) => (
              <dd key={c} className="break-words text-cybermuted">
                {c}
              </dd>
            ))}
          </div>
        ))}
      </dl>
    </details>
  );
}

export default function EngagementReportSection({ engagementId, accessToken, onLoaded }: { engagementId: string; accessToken: string; onLoaded?: (published: boolean) => void }) {
  const [data, setData] = useState<Loaded | null>(null);
  const [versions, setVersions] = useState<Version[] | "failed">([]);
  const [watch, setWatch] = useState<Record<string, Watch> | "failed">({});
  const [failed, setFailed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    const r = await fetch(`/api/engagements/${engagementId}/report`, { headers: { Authorization: `Bearer ${accessToken}` } }).catch(() => null);
    const loaded = r?.ok ? ((await r.json()) as Loaded) : null;
    if (loaded) setData(loaded);
    else setFailed(r?.status !== 404);
    onLoaded?.(r?.ok === true);
    if (!r?.ok) return;
    const v = await fetch(`/api/engagements/${engagementId}/report-versions`, { headers: { Authorization: `Bearer ${accessToken}` } }).catch(() => null);
    setVersions(v?.ok ? ((await v.json()) as { versions: Version[] }).versions : "failed");
    if (!loaded?.items.some((i) => i.retest_status === "fixed")) return;
    const w = await fetch(`/api/engagements/${engagementId}/watch`, { headers: { Authorization: `Bearer ${accessToken}` } }).catch(() => null);
    setWatch(w?.ok ? (((await w.json()) as { watch?: Record<string, Watch> }).watch ?? "failed") : "failed");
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
      body: JSON.stringify({ action: "acknowledge", seen_updated_at: data?.report.updated_at }),
    }).catch(() => null);
    setBusy(false);
    if (r?.ok) {
      const { report } = (await r.json()) as { report: Report };
      setData((d) => (d ? { ...d, report: { ...d.report, ...report } } : d));
    } else setError(r?.status === 409 ? "This report has been updated since you opened it. Reload the page to read the latest version." : "That didn't go through. Try again.");
  }

  async function downloadVersion(version: number) {
    setBusy(true);
    setError(null);
    const ok = await downloadFile(`/api/engagements/${engagementId}/report-versions?version=${version}`, accessToken, `security-testing-report-v${version}.json`);
    setBusy(false);
    if (!ok) setError("That copy couldn't be downloaded. Try again in a minute.");
  }

  async function download(kind: "pdf" | "docx" | "json", version: "full" | "board" = "full") {
    setBusy(true);
    setError(null);
    const ok = await downloadFile(`/api/engagements/${engagementId}/report-${kind}${version === "board" ? "?version=board" : ""}`, accessToken, `security-testing-${version === "board" ? "board-summary" : "report"}.${kind}`);
    setBusy(false);
    if (!ok) setError(`The ${{ pdf: "PDF", docx: "Word file", json: "data file" }[kind]} couldn't be produced. Try again in a minute.`);
  }

  if (!data) return failed ? <p className="mt-6 text-sm text-cybermuted">Your report couldn&apos;t be loaded. Refresh to try again.</p> : null;
  const { report, items } = data;
  const scanned = scannerResultsText(report.scanner_results);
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
      {scanned.length > 0 && <p className="mt-1 text-sm text-cybermuted">{scanned.join(" ")}</p>}

      {data.returned === null && <p className="mt-3 text-sm text-warning">We couldn&apos;t check whether later scans have seen a fixed finding again. Reload the page to try again.</p>}

      {watch === "failed" && data.returned !== null && <p className="mt-3 text-sm text-cybermuted">We couldn&apos;t check which fixed findings your scans have looked for since. Reload the page to try again.</p>}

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
              <SinceRetest back={data.returned?.[it.id]} watch={data.returned === null || watch === "failed" ? undefined : watch[it.id]} />
              {it.business_impact && <p className="mt-1 text-xs text-cybermuted">{it.business_impact}</p>}
              <FindingCves cves={it.cve_ids} threats={it.threats} />
              <RelatedControls refs={it.control_refs ?? []} />
              <Screenshots shots={it.screenshots} accessToken={accessToken} url={(id) => `/api/engagements/${engagementId}/screenshots?screenshot=${id}`} />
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
        <Button variant="secondary" disabled={busy} onClick={() => void download("pdf")}>
          Download PDF
        </Button>
        <Button variant="secondary" disabled={busy} onClick={() => void download("pdf", "board")}>
          Board summary (PDF)
        </Button>
        <Button variant="ghost" disabled={busy} onClick={() => void download("docx")}>
          Download Word copy
        </Button>
        <Button variant="ghost" disabled={busy} onClick={() => void download("json")}>
          Download data (JSON)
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

      {versions === "failed" && <p className="mt-4 text-sm text-cybermuted">The copies we keep couldn&apos;t be loaded. Refresh to try again.</p>}
      {versions !== "failed" && versions.length > 0 && (
        <details className="mt-4 border-t border-cyberborder pt-3 text-sm">
          <summary className="cursor-pointer py-1">Copies we keep ({versions.length})</summary>
          <p className="mt-2 text-xs text-cybermuted">
            Each time this report is published, corrected or updated after a retest, we keep it exactly as it was. A download above is made from the record as it is now, and says which copy it matches. The fingerprint (SHA-256) lets anyone check that a copy hasn&apos;t been changed. The files are deleted with the test&apos;s evidence.
          </p>
          <ul className="mt-2 space-y-3">
            {versions.map((v) => (
              <li key={v.version}>
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                  <span>
                    Version {v.version}, {v.published_at.slice(0, 10)}
                  </span>
                  {v.content_deleted_at ? (
                    <span className="text-xs text-cybermuted">File deleted {v.content_deleted_at.slice(0, 10)}</span>
                  ) : (
                    <Button size="sm" variant="ghost" disabled={busy} aria-label={`Download version ${v.version}`} onClick={() => void downloadVersion(v.version)}>
                      Download
                    </Button>
                  )}
                </div>
                <code className="block break-all text-xs text-cybermuted">{v.sha256}</code>
              </li>
            ))}
          </ul>
        </details>
      )}
    </Card>
  );
}
