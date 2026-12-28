"use client";

// The internal all-clients report by email (src/lib/threatWatch/portfolioReport.ts).
// For the agency's own use: it lists every client, so it goes only to people
// on the agency's own account, and the PDF says on every page that it is
// internal. Sent by a job that runs a few times a day, so it arrives on the
// first run after it falls due, not at a set time.

import { useCallback, useEffect, useState } from "react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardTitle } from "@/components/ui/card";
import type { PortfolioSchedule } from "@/lib/threatWatch/portfolioReport";
import { callApi, SELECT_CLASS, type Options } from "./api";
import { shortDate } from "./ExposureRows";

const API = "/api/threats/portfolio/schedules";
const FREQUENCIES = ["daily", "weekly", "monthly"] as const;
type Frequency = (typeof FREQUENCIES)[number];

export function PortfolioSchedules({ token }: { token: string }) {
  const [state, setState] = useState<{ kind: "loading" } | { kind: "error"; message: string } | { kind: "ready"; schedules: PortfolioSchedule[]; emails: string[] | null }>({ kind: "loading" });
  const [format, setFormat] = useState<"pdf" | "csv">("pdf");
  const [frequency, setFrequency] = useState<Frequency>("weekly");
  const [recipients, setRecipients] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const load = useCallback(async () => {
    const [s, o] = await Promise.all([callApi<{ schedules: PortfolioSchedule[] }>(token, API), callApi<Options>(token, "/api/threats/exposures/options")]);
    if (!s.ok) return setState({ kind: "error", message: s.error });
    if (!Array.isArray(s.body.schedules)) return setState({ kind: "error", message: "We couldn't read the scheduled reports." });
    const emails = o.ok && Array.isArray(o.body.people) ? o.body.people.flatMap((p) => (p.email ? [p.email] : [])) : null;
    setState({ kind: "ready", schedules: s.body.schedules, emails });
  }, [token]);
  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    void load();
  }, [load]);
  if (state.kind === "loading") return null;
  const change = async (id: string, method: "PATCH" | "DELETE", body: Record<string, unknown> = {}) => {
    setError(null);
    const r = await callApi(token, API, method, { id, ...body });
    if (!r.ok) setError(r.error);
    await load();
  };
  const save = async () => {
    setBusy(true);
    setError(null);
    const r = await callApi(token, API, "POST", { format, frequency, recipients });
    setBusy(false);
    if (!r.ok) return setError(r.error);
    setRecipients([]);
    await load();
  };
  return (
    <Card className="space-y-3">
      <CardTitle>Internal all-clients report by email</CardTitle>
      <p className="text-sm text-warning">Internal: lists all your clients, not for sending to a client. It goes only to you and your team.</p>
      {state.kind === "error" ? (
        <Alert variant="danger">{state.message}</Alert>
      ) : (
        <>
          {state.schedules.length > 0 && (
            <ul className="space-y-2">
              {state.schedules.map((s) => (
                <li key={s.id} className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-cyberborder px-3 py-2 text-sm">
                  <div>
                    <p className="font-medium text-cybertext">
                      {s.frequency[0].toUpperCase() + s.frequency.slice(1)} · {s.format.toUpperCase()}
                      {!s.enabled && <span className="text-cybermuted"> (paused)</span>}
                    </p>
                    <p className="text-xs text-cybermuted wrap-anywhere">
                      To {s.recipients.join(", ")} · {s.lastSent ? `last sent ${shortDate(s.lastSent)}` : "not sent yet"}
                    </p>
                  </div>
                  <div className="flex gap-2">
                    <Button size="sm" variant="secondary" onClick={() => change(s.id, "PATCH", { enabled: !s.enabled })}>
                      {s.enabled ? "Pause" : "Resume"}
                    </Button>
                    <Button size="sm" variant="danger" onClick={() => change(s.id, "DELETE")}>
                      Delete
                    </Button>
                  </div>
                </li>
              ))}
            </ul>
          )}
          {state.emails === null ? (
            <p className="text-sm text-warning">We couldn&apos;t read who is on your account, so you can&apos;t set one up just now.</p>
          ) : (
            <div className="space-y-3 rounded-md border border-cyberborder p-3">
              <div className="grid gap-3 sm:grid-cols-2">
                <label className="block space-y-1 text-sm">
                  <span className="font-medium text-cybertext">How often</span>
                  <select className={SELECT_CLASS} value={frequency} onChange={(e) => setFrequency(e.target.value as Frequency)}>
                    {FREQUENCIES.map((f) => (
                      <option key={f} value={f}>
                        {f[0].toUpperCase() + f.slice(1)}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="block space-y-1 text-sm">
                  <span className="font-medium text-cybertext">Format</span>
                  <select className={SELECT_CLASS} value={format} onChange={(e) => setFormat(e.target.value as "pdf" | "csv")}>
                    <option value="pdf">PDF</option>
                    <option value="csv">CSV</option>
                  </select>
                </label>
              </div>
              <fieldset className="space-y-1">
                <legend className="text-sm font-medium text-cybertext">Send to (you and your team only)</legend>
                {state.emails.map((e) => (
                  <label key={e} className="flex min-h-6 items-center gap-2 text-sm text-cybertext max-md:min-h-11">
                    <input type="checkbox" checked={recipients.includes(e)} onChange={(ev) => setRecipients(ev.target.checked ? [...recipients, e] : recipients.filter((x) => x !== e))} />
                    <span className="wrap-anywhere">{e}</span>
                  </label>
                ))}
              </fieldset>
              <p className="text-xs text-cybermuted">Reports are sent a few times a day, so one arrives on the first run after it falls due rather than at a set time. Your plan, your clients and who is on your team are checked again each time.</p>
              <Button onClick={save} disabled={busy || recipients.length === 0}>
                {busy ? "Saving…" : "Schedule it"}
              </Button>
            </div>
          )}
          {error && <Alert variant="danger">{error}</Alert>}
        </>
      )}
    </Card>
  );
}
