"use client";

// Threat Watch reports (docs/THREAT-WATCH.md §3.8): make one now, or have one
// sent by email on a schedule. A report covers one account and, if chosen,
// one saved view's rows. Scheduled ones go only to people on the account and
// are sent by a job that runs a few times a day, so they arrive on the first
// run after they fall due, not at a set time.

import { useCallback, useEffect, useState } from "react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardTitle } from "@/components/ui/card";
import { DEFAULT_SECTIONS, FORMAT_LABELS, REPORT_FORMATS, REPORT_SECTIONS, SECTION_LABELS, type ReportFormat, type ReportSection } from "@/lib/threatWatch/reportSections";
import type { ThreatSchedule } from "@/lib/threatWatch/threatReportSchedule";
import type { SavedView } from "@/lib/threatWatch/views";
import { callApi, SELECT_CLASS, withAccount, type Options } from "./api";
import { shortDate } from "./ExposureRows";

const FREQUENCIES = ["daily", "weekly", "monthly"] as const;
type Frequency = (typeof FREQUENCIES)[number];

function Sections({ value, onChange, name }: { value: ReportSection[]; onChange: (v: ReportSection[]) => void; name: string }) {
  return (
    <fieldset className="space-y-1">
      <legend className="text-sm font-medium text-cybertext">Sections</legend>
      <div className="grid gap-1 sm:grid-cols-2">
        {REPORT_SECTIONS.map((s) => (
          <label key={s} className="flex min-h-6 items-center gap-2 text-sm text-cybertext max-md:min-h-11">
            <input type="checkbox" name={name} checked={value.includes(s)} onChange={(e) => onChange(e.target.checked ? [...value, s] : value.filter((x) => x !== s))} />
            {SECTION_LABELS[s]}
          </label>
        ))}
      </div>
    </fieldset>
  );
}

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <label className="block space-y-1 text-sm">
      <span className="font-medium text-cybertext">{label}</span>
      {children}
    </label>
  );
}

function RunNow({ token, account, views }: { token: string; account?: string; views: SavedView[] }) {
  const [viewId, setViewId] = useState("");
  const [format, setFormat] = useState<ReportFormat>("pdf");
  const [sections, setSections] = useState<ReportSection[]>(DEFAULT_SECTIONS);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const run = async () => {
    setBusy(true);
    setError(null);
    const qs = new URLSearchParams({ format, sections: sections.join(",") });
    if (viewId) qs.set("view", viewId);
    try {
      const res = await fetch(withAccount("/api/threats/report", account, qs), { headers: { Authorization: `Bearer ${token}` } });
      if (!res.ok) {
        const body = (await res.json().catch(() => ({}))) as { error?: unknown };
        setError(typeof body.error === "string" ? body.error : "We couldn't make the report.");
        return;
      }
      const name = /filename="([^"]+)"/.exec(res.headers.get("Content-Disposition") ?? "")?.[1] ?? `threat-watch-report.${format}`;
      const url = URL.createObjectURL(await res.blob());
      const a = document.createElement("a");
      a.href = url;
      a.download = name;
      a.click();
      URL.revokeObjectURL(url);
    } catch {
      setError("We couldn't reach the server.");
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card className="space-y-4">
      <CardTitle>Make a report now</CardTitle>
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label="Which exposures">
          <select className={SELECT_CLASS} value={viewId} onChange={(e) => setViewId(e.target.value)}>
            <option value="">Every exposure on the account</option>
            {views.map((v) => (
              <option key={v.id} value={v.id} disabled={v.broken !== null}>
                {v.name}
                {v.broken ? " (needs fixing)" : ""}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Format">
          <select className={SELECT_CLASS} value={format} onChange={(e) => setFormat(e.target.value as ReportFormat)}>
            {REPORT_FORMATS.map((f) => (
              <option key={f} value={f}>
                {FORMAT_LABELS[f]}
              </option>
            ))}
          </select>
        </Field>
      </div>
      <Sections value={sections} onChange={setSections} name="run-sections" />
      <p className="text-xs text-cybermuted">Choose only the one-page board summary for a single page to hand to a board or owner.</p>
      {error && <Alert variant="danger">{error}</Alert>}
      <Button onClick={run} disabled={busy || sections.length === 0}>
        {busy ? "Making the report…" : "Download the report"}
      </Button>
    </Card>
  );
}

function NewSchedule({ token, account, views, people, onMade }: { token: string; account?: string; views: SavedView[]; people: Options["people"]; onMade: () => void }) {
  const usable = views.filter((v) => v.broken === null);
  const [viewId, setViewId] = useState(usable[0]?.id ?? "");
  const [format, setFormat] = useState<ReportFormat>("pdf");
  const [frequency, setFrequency] = useState<Frequency>("weekly");
  const [sections, setSections] = useState<ReportSection[]>(DEFAULT_SECTIONS);
  const [recipients, setRecipients] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const emails = (people ?? []).flatMap((p) => (p.email ? [p.email] : []));
  if (usable.length === 0) return <p className="text-sm text-cybermuted">A scheduled report sends a saved view&apos;s rows. Save a view on the exposures page first.</p>;
  if (people === null) return <p className="text-sm text-warning">We couldn&apos;t read who is on the account, so we can&apos;t set up a report just now.</p>;
  const save = async () => {
    setBusy(true);
    setError(null);
    const r = await callApi<{ schedule: ThreatSchedule }>(token, withAccount("/api/threats/report/schedules", account), "POST", { view_id: viewId, format, frequency, sections, recipients });
    setBusy(false);
    if (!r.ok) return setError(r.error);
    setRecipients([]);
    onMade();
  };
  return (
    <div className="space-y-3 rounded-md border border-cyberborder p-3">
      <h3 className="text-sm font-semibold text-cybertext">Send one by email</h3>
      <div className="grid gap-3 sm:grid-cols-3">
        <Field label="Saved view">
          <select className={SELECT_CLASS} value={viewId} onChange={(e) => setViewId(e.target.value)}>
            {usable.map((v) => (
              <option key={v.id} value={v.id}>
                {v.name}
              </option>
            ))}
          </select>
        </Field>
        <Field label="How often">
          <select className={SELECT_CLASS} value={frequency} onChange={(e) => setFrequency(e.target.value as Frequency)}>
            {FREQUENCIES.map((f) => (
              <option key={f} value={f}>
                {f[0].toUpperCase() + f.slice(1)}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Format">
          <select className={SELECT_CLASS} value={format} onChange={(e) => setFormat(e.target.value as ReportFormat)}>
            {REPORT_FORMATS.map((f) => (
              <option key={f} value={f}>
                {FORMAT_LABELS[f]}
              </option>
            ))}
          </select>
        </Field>
      </div>
      <Sections value={sections} onChange={setSections} name="schedule-sections" />
      <fieldset className="space-y-1">
        <legend className="text-sm font-medium text-cybertext">Send to (people on this account only)</legend>
        {emails.map((e) => (
          <label key={e} className="flex min-h-6 items-center gap-2 text-sm text-cybertext max-md:min-h-11">
            <input type="checkbox" checked={recipients.includes(e)} onChange={(ev) => setRecipients(ev.target.checked ? [...recipients, e] : recipients.filter((x) => x !== e))} />
            <span className="wrap-anywhere">{e}</span>
          </label>
        ))}
      </fieldset>
      <p className="text-xs text-cybermuted">Reports are sent a few times a day, so one arrives on the first run after it falls due rather than at a set time. Personal views are read as you; anyone who leaves the account stops getting it.</p>
      {error && <Alert variant="danger">{error}</Alert>}
      <Button onClick={save} disabled={busy || recipients.length === 0 || sections.length === 0 || !viewId}>
        {busy ? "Saving…" : "Schedule it"}
      </Button>
    </div>
  );
}

export function ReportCenter({ token, account }: { token: string; account?: string }) {
  const [state, setState] = useState<{ kind: "loading" } | { kind: "error"; message: string } | { kind: "ready"; views: SavedView[]; options: Options; schedules: ThreatSchedule[] | null }>({ kind: "loading" });
  const [error, setError] = useState<string | null>(null);
  const load = useCallback(async () => {
    const [v, o, s] = await Promise.all([
      callApi<{ views: SavedView[] }>(token, withAccount("/api/threats/views", account)),
      callApi<Options>(token, withAccount("/api/threats/exposures/options", account)),
      callApi<{ schedules: ThreatSchedule[] }>(token, withAccount("/api/threats/report/schedules", account)),
    ]);
    if (!v.ok) return setState({ kind: "error", message: v.error });
    if (!o.ok) return setState({ kind: "error", message: o.error });
    setState({ kind: "ready", views: v.body.views, options: o.body, schedules: s.ok ? s.body.schedules : null });
  }, [token, account]);
  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    void load();
  }, [load]);
  if (state.kind === "loading") return <p className="text-sm text-cybermuted">Loading…</p>;
  if (state.kind === "error") return <Alert variant="danger">{state.message}</Alert>;
  const { views, options, schedules } = state;
  const viewName = (id: string | null) => views.find((v) => v.id === id)?.name ?? "a view you can't open";
  const change = async (id: string, method: "PATCH" | "DELETE", body: Record<string, unknown> = {}) => {
    setError(null);
    const r = await callApi(token, withAccount("/api/threats/report/schedules", account), method, { id, ...body });
    if (!r.ok) setError(r.error);
    await load();
  };
  return (
    <div className="space-y-6">
      <RunNow token={token} account={account} views={views} />
      <Card className="space-y-4">
        <CardTitle>Scheduled reports</CardTitle>
        {schedules === null ? (
          <p className="text-sm text-warning">We couldn&apos;t read the scheduled reports just now. Reload the page to try again.</p>
        ) : schedules.length === 0 ? (
          <p className="text-sm text-cybermuted">None yet.</p>
        ) : (
          <ul className="space-y-2">
            {schedules.map((s) => (
              <li key={s.id} className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-cyberborder px-3 py-2 text-sm">
                <div className="space-y-0.5">
                  <p className="font-medium text-cybertext">
                    {s.needsView ? "Its view was deleted: choose another to start it again" : viewName(s.viewId)} · {s.frequency} · {FORMAT_LABELS[s.format]}
                    {!s.enabled && <span className="text-cybermuted"> (paused)</span>}
                  </p>
                  <p className="text-xs text-cybermuted wrap-anywhere">
                    To {s.recipients.join(", ")} · {s.lastSent ? `last sent ${shortDate(s.lastSent)}` : "not sent yet"}
                  </p>
                </div>
                {options.rights.act && (
                  <div className="flex gap-2">
                    <Button size="sm" variant="secondary" onClick={() => change(s.id, "PATCH", { enabled: !s.enabled })}>
                      {s.enabled ? "Pause" : "Resume"}
                    </Button>
                    <Button size="sm" variant="danger" onClick={() => change(s.id, "DELETE")}>
                      Delete
                    </Button>
                  </div>
                )}
              </li>
            ))}
          </ul>
        )}
        {error && <Alert variant="danger">{error}</Alert>}
        {options.rights.act && schedules !== null && <NewSchedule token={token} account={account} views={views} people={options.people} onMade={load} />}
      </Card>
    </div>
  );
}
