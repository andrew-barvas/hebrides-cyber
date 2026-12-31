"use client";

// What has happened so far, on the customer's engagement page
// (GET /api/engagements/<id>/progress): the test areas covered, the findings our
// engineer has confirmed, and the defence check, where the customer looks for
// each test in their own logs and says whether anything noticed it. Sections
// with nothing to show yet stay hidden. Once the report is published it lists
// the findings, so the ones here are left out (hideFindings).
import { useCallback, useEffect, useState } from "react";
import EvidenceFingerprint from "@/components/EvidenceFingerprint";
import FindingCves from "@/components/FindingCves";
import Screenshots from "@/components/Screenshots";
import { Button } from "@/components/ui/button";
import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input, Label } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { scoreCvss } from "@/lib/cvss";
import { COVERAGE_LABEL, areaName, byList, coverageProgress, guidesFor, testsLine } from "@/lib/engagementCoverage";
import { DEFENCE_RESPONSES, RESPONSE_LABEL, defenceAdvice, describeMinutes, type DefenceResponse, type DefenceSummary } from "@/lib/engagementDefence";
import type { ActivityEntry, CustomerProgress } from "@/lib/engagementProgress";
import { downloadFile } from "@/lib/downloadFile";
import { formatWhen } from "@/lib/engagementStatus";

const SELECT = "h-10 w-full rounded-md border border-cyberborder bg-cyberbg px-2 text-sm text-cybertext";

export default function EngagementProgressSection({ engagementId, accessToken, hideFindings = false }: { engagementId: string; accessToken: string; hideFindings?: boolean }) {
  const [data, setData] = useState<CustomerProgress | null>(null);
  const [failed, setFailed] = useState(false);

  const load = useCallback(async () => {
    const r = await fetch(`/api/engagements/${engagementId}/progress`, { headers: { Authorization: `Bearer ${accessToken}` } }).catch(() => null);
    if (r?.ok) {
      setData((await r.json()) as CustomerProgress);
      setFailed(false);
    } else setFailed(r?.status !== 503);
  }, [engagementId, accessToken]);

  useEffect(() => {
    void load();
  }, [load]);

  async function answer(activityId: string, body: { response: DefenceResponse; noticedAt: string | null; note: string }): Promise<string | null> {
    const r = await fetch(`/api/engagements/${engagementId}/activity`, {
      method: "POST",
      headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ activityId, ...body }),
    }).catch(() => null);
    if (!r?.ok) {
      const said = (await r?.json().catch(() => null)) as { error?: string } | null;
      return said?.error ?? "Your answer wasn't saved. Try again.";
    }
    await load();
    return null;
  }

  if (!data) return failed ? <p className="mt-6 text-sm text-cybermuted">Progress on this test couldn&apos;t be loaded. Refresh to try again.</p> : null;
  const started = data.coverage.some((c) => c.status !== "not_started");
  return (
    <>
      {started && <Coverage entries={data.coverage} />}
      {!hideFindings && data.findings.length > 0 && <Findings findings={data.findings} engagementId={engagementId} accessToken={accessToken} />}
      {data.activity.length > 0 && <DefenceCheck activity={data.activity} summary={data.defence} onAnswer={answer} onDownload={() => downloadFile(`/api/engagements/${engagementId}/activity`, accessToken, "test-timeline.csv")} />}
    </>
  );
}

function Coverage({ entries }: { entries: CustomerProgress["coverage"] }) {
  const { done, applicable } = coverageProgress(entries);
  const lists = byList(entries);
  return (
    <Card className="mt-6">
      <CardHeader>
        <div>
          <CardTitle as="h2">What&apos;s been tested</CardTitle>
          <CardDescription>
            {done} of {applicable} areas done, following {guidesFor(entries)}.
          </CardDescription>
        </div>
      </CardHeader>
      <progress className="h-2 w-full accent-neon" max={applicable} value={done} aria-label="Test areas done" />
      {lists.map((l) => (
      <div key={l.id}>
      {lists.length > 1 && <h3 className="mt-4 text-sm font-medium">{l.name}</h3>}
      <ul className="mt-3 divide-y divide-cyberborder text-sm">
        {l.entries.map((c) => (
          <li key={c.area} className="flex flex-wrap items-baseline justify-between gap-x-4 py-2">
            <span>
              <span className="font-medium">{c.name}</span> <span className="text-cybermuted">{c.status === "not_applicable" && c.note ? c.note : c.plain}</span>
              {c.tests && <span className="block break-words text-cybermuted">{testsLine(c.tests)}</span>}
            </span>
            <span className={c.status === "done" ? "text-neon" : c.status === "in_progress" ? "text-warning" : "text-cybermuted"}>{COVERAGE_LABEL[c.status]}</span>
          </li>
        ))}
      </ul>
      </div>
      ))}
    </Card>
  );
}

function Findings({ findings, engagementId, accessToken }: { findings: CustomerProgress["findings"]; engagementId: string; accessToken: string }) {
  const open = findings.filter((f) => f.status === "confirmed").length;
  return (
    <Card className="mt-6">
      <CardHeader>
        <div>
          <CardTitle as="h2">Found so far</CardTitle>
          <CardDescription>
            {open} confirmed. You can start fixing these now: you don&apos;t need to wait for the report.
          </CardDescription>
        </div>
      </CardHeader>
      <ol className="space-y-2">
        {findings.map((f) => {
          const cvss = f.cvss_vector ? scoreCvss(f.cvss_vector) : null;
          return (
            <li key={f.id} className="rounded-md border border-cyberborder p-3 text-sm">
              <p className="break-words font-medium">
                <span className="mr-2 text-xs uppercase text-cybermuted">{f.severity}</span>
                {f.title}
              </p>
              <p className="break-all text-xs text-cybermuted">
                {f.host}
                {areaName(f.area) ? ` · ${areaName(f.area)}` : ""}
                {cvss ? ` · CVSS ${cvss.version} ${cvss.score.toFixed(1)}` : ""}
                {f.confirmed_at ? ` · confirmed ${formatWhen(f.confirmed_at)}` : ""}
              </p>
              <FindingCves cves={f.cve_ids} threats={f.threats} />
              {f.status === "withdrawn" ? (
                <p className="mt-2 text-cybermuted">{f.withdrawn_reason ? `Withdrawn: ${f.withdrawn_reason}` : "Withdrawn."}</p>
              ) : (
                <>
                  {f.business_impact && <p className="mt-2 whitespace-pre-line">{f.business_impact}</p>}
                  {(f.evidence || f.remediation || f.screenshots?.length > 0) && (
                    <details className="mt-2">
                      <summary className="cursor-pointer text-cybermuted">Evidence and how to fix it</summary>
                      {f.evidence && <p className="mt-2 whitespace-pre-line break-words">{f.evidence}</p>}
                      {f.evidence && <EvidenceFingerprint sha256={f.evidence_sha256} shownSha256={f.evidence_shown_sha256} changedAt={f.evidence_changed_at} />}
                      <Screenshots shots={f.screenshots} accessToken={accessToken} url={(id) => `/api/engagements/${engagementId}/screenshots?screenshot=${id}`} />
                      {f.remediation && <p className="mt-2 whitespace-pre-line break-words">{f.remediation}</p>}
                    </details>
                  )}
                </>
              )}
            </li>
          );
        })}
      </ol>
    </Card>
  );
}

type Answer = (activityId: string, body: { response: DefenceResponse; noticedAt: string | null; note: string }) => Promise<string | null>;

function DefenceCheck({ activity, summary, onAnswer, onDownload }: { activity: ActivityEntry[]; summary: DefenceSummary; onAnswer: Answer; onDownload: () => Promise<boolean> }) {
  const [download, setDownload] = useState<"idle" | "busy" | "failed">("idle");
  return (
    <Card className="mt-6">
      <CardHeader>
        <div>
          <CardTitle as="h2">Did your defences notice?</CardTitle>
          <CardDescription>Here is what we ran and when. Look for each one in your own logs and alerts, then tell us what happened. It shows what would go unseen in a real attack.</CardDescription>
        </div>
      </CardHeader>
      <p className="text-sm font-medium" role="status">
        {summary.noticedPercent === null
          ? `${summary.answered} of ${summary.shared} checked.`
          : `Noticed ${summary.noticed} of ${summary.scored} (${summary.noticedPercent}%)${summary.medianMinutesToNotice === null ? "" : `, half of them within ${describeMinutes(summary.medianMinutesToNotice)}`}. ${summary.answered} of ${summary.shared} checked.`}
      </p>
      {summary.gaps.length > 0 && (
        <div className="mt-3 text-sm">
          <h3 className="font-semibold">Where to improve first</h3>
          <ul className="mt-1 list-disc space-y-1 pl-5">
            {summary.gaps.map((g) => (
              <li key={g.name}>
                <span className="font-medium">{g.name}:</span> {g.advice}
              </li>
            ))}
          </ul>
        </div>
      )}
      <ul className="mt-3 space-y-2">
        {activity.map((a) => (
          <ActivityRow key={`${a.id}-${a.responded_at}`} entry={a} onAnswer={onAnswer} />
        ))}
      </ul>
      <Button
        className="mt-3"
        size="sm"
        variant="secondary"
        disabled={download === "busy"}
        onClick={() => {
          setDownload("busy");
          void onDownload().then((ok) => setDownload(ok ? "idle" : "failed"));
        }}
      >
        Download this list (CSV)
      </Button>
      <p className="mt-1 text-xs text-cybermuted">For whoever looks after your logs. Times in the file are UTC.</p>
      {download === "failed" && (
        <p role="alert" className="mt-1 text-sm text-danger">
          The file couldn&apos;t be downloaded. Try again.
        </p>
      )}
    </Card>
  );
}

function ActivityRow({ entry, onAnswer }: { entry: ActivityEntry; onAnswer: Answer }) {
  const [open, setOpen] = useState(false);
  const [response, setResponse] = useState<DefenceResponse | "">(entry.response ?? "");
  const [minutes, setMinutes] = useState(() => (entry.noticed_at ? String(Math.round((Date.parse(entry.noticed_at) - Date.parse(entry.started_at)) / 60_000)) : ""));
  const [note, setNote] = useState(entry.response_note);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const timed = response === "blocked" || response === "alerted";

  async function save() {
    if (!response) return;
    setBusy(true);
    setError(null);
    const after = timed && minutes.trim() ? Number(minutes) : null;
    if (after !== null && (!Number.isFinite(after) || after < 0)) {
      setBusy(false);
      return setError("Give the minutes as a number, 0 or more.");
    }
    const problem = await onAnswer(entry.id, { response, noticedAt: after === null ? null : new Date(Date.parse(entry.started_at) + after * 60_000).toISOString(), note: note.trim() });
    setBusy(false);
    setError(problem);
    if (!problem) setOpen(false);
  }

  return (
    <li className="rounded-md border border-cyberborder p-3 text-sm">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <p className="font-medium">{entry.description}</p>
          <p className="break-all text-xs text-cybermuted">
            {entry.host} · {formatWhen(entry.started_at)}
            {entry.ended_at ? ` to ${formatWhen(entry.ended_at)}` : ""}
            {areaName(entry.area) ? ` · ${areaName(entry.area)}` : ""}
            {entry.source_ip ? ` · from ${entry.source_ip}` : ""}
          </p>
          {entry.response && <p className="mt-1">{RESPONSE_LABEL[entry.response]}</p>}
        </div>
        {!open && (
          <Button size="sm" variant={entry.response ? "ghost" : "secondary"} onClick={() => setOpen(true)} aria-label={`${entry.response ? "Change" : "Answer"}: ${entry.description}, ${entry.host}`}>
            {entry.response ? "Change" : "Answer"}
          </Button>
        )}
      </div>
      {open && (
        <div className="mt-3 max-w-md space-y-3">
          <div className="space-y-1">
            <Label htmlFor={`response-${entry.id}`}>What happened?</Label>
            <select id={`response-${entry.id}`} className={SELECT} value={response} onChange={(e) => setResponse(e.target.value as DefenceResponse)}>
              <option value="" disabled>
                Choose one
              </option>
              {DEFENCE_RESPONSES.map((r) => (
                <option key={r} value={r}>
                  {RESPONSE_LABEL[r]}
                </option>
              ))}
            </select>
          </div>
          {timed && (
            <div className="space-y-1">
              <Label htmlFor={`minutes-${entry.id}`}>How many minutes after it started? (optional)</Label>
              <Input id={`minutes-${entry.id}`} inputMode="numeric" value={minutes} onChange={(e) => setMinutes(e.target.value)} className="w-32" />
            </div>
          )}
          {(response === "logged" || response === "not_noticed") && <p className="text-cybermuted">{defenceAdvice(entry.area)}</p>}
          <div className="space-y-1">
            <Label htmlFor={`note-${entry.id}`}>Note (optional)</Label>
            <Textarea id={`note-${entry.id}`} rows={2} maxLength={2000} value={note} onChange={(e) => setNote(e.target.value)} />
          </div>
          {error && (
            <p role="alert" className="text-danger">
              {error}
            </p>
          )}
          <div className="flex gap-2">
            <Button size="sm" disabled={busy || !response} onClick={() => void save()}>
              Save answer
            </Button>
            <Button size="sm" variant="ghost" disabled={busy} onClick={() => setOpen(false)}>
              Cancel
            </Button>
          </div>
        </div>
      )}
    </li>
  );
}
