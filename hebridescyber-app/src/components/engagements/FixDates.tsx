"use client";

// When each finding will be fixed, agreed between the customer and the testing
// team, for both screens (/api/engagements/<id>/fix-dates, migration 138).
import { useCallback, useEffect, useState } from "react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Input, Label } from "@/components/ui/input";
import type { FindingFixDate, FixDateOffer } from "@/lib/engagementFixDates";

const day = (d: string) => new Date(d).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });

export function FixDates({ engagementId, accessToken, asTeam = false }: { engagementId: string; accessToken: string; asTeam?: boolean }) {
  const [findings, setFindings] = useState<FindingFixDate[] | null>(null);
  const [failed, setFailed] = useState(false);
  const [chosen, setChosen] = useState<string[]>([]);
  const [dueOn, setDueOn] = useState("");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState("");
  const url = `/api/engagements/${engagementId}/fix-dates`;
  const ids = `fix-date-${asTeam ? "team" : "customer"}`;
  const them = asTeam ? "the customer" : "the testing team";
  const who = (o: Pick<FixDateOffer, "fromTeam">) => (o.fromTeam === asTeam ? "you" : them);

  const load = useCallback(async () => {
    const r = await fetch(url, { headers: { Authorization: `Bearer ${accessToken}` } }).catch(() => null);
    setFailed(!r?.ok);
    if (r?.ok) setFindings(((await r.json()) as { findings: FindingFixDate[] }).findings);
  }, [url, accessToken]);
  useEffect(() => {
    void load();
  }, [load]);

  async function act(body: object, done: string) {
    setBusy(true);
    setError(null);
    setNotice("");
    const r = await fetch(url, { method: "POST", headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" }, body: JSON.stringify(body) }).catch(() => null);
    const answer = (await r?.json().catch(() => null)) as { error?: string; workListSaved?: boolean } | null;
    if (r?.ok) {
      setChosen([]);
      setNote("");
      setNotice(answer?.workListSaved === false ? `${done} The date on the work list couldn't be changed, so set it there too.` : done);
    } else setError(answer?.error ?? "That didn't go through. Try again.");
    await load();
    setBusy(false);
  }

  if (!findings) return failed ? <p className="text-sm text-cybermuted">Fix dates couldn&apos;t be loaded. Refresh to try again.</p> : null;
  if (findings.length === 0) return <p className="text-sm text-cybermuted">Dates can be agreed once a finding is confirmed.</p>;
  const waiting = findings.filter((f) => f.open && f.open.fromTeam !== asTeam);
  const picked = findings.filter((f) => chosen.includes(f.id));
  const moving = picked.some((f) => f.agreed);

  return (
    <div className="space-y-4">
      {failed && <p className="text-sm text-warning">This may be out of date: it couldn&apos;t be loaded again.</p>}
      {error && (
        <Alert variant="danger" role="alert">
          {error}
        </Alert>
      )}
      <p role="status" className={notice ? "text-sm text-cybertext" : "sr-only"}>
        {notice}
      </p>
      {waiting.length > 1 && (
        <Button variant="secondary" disabled={busy} onClick={() => void act({ action: "agree", proposalIds: waiting.map((f) => f.open!.id) }, "All agreed.")}>
          Agree to all {waiting.length} dates
        </Button>
      )}
      <ul className="space-y-3">
        {findings.map((f) => (
          <li key={f.id} className="rounded-md border border-cyberborder p-3 text-sm">
            <div className="flex items-start gap-2">
              {!f.fixed && (
                <input
                  type="checkbox"
                  className="mt-1"
                  aria-label={`Choose ${f.title} on ${f.host}`}
                  checked={chosen.includes(f.id)}
                  onChange={(e) => setChosen(e.target.checked ? [...chosen, f.id] : chosen.filter((c) => c !== f.id))}
                />
              )}
              <div className="min-w-0 flex-1 break-words">
                <p className="font-medium">
                  {f.title} <span className="font-normal text-cybermuted">({f.severity}, {f.host})</span>
                </p>
                {f.fixed ? (
                  <p className="text-neon">Shown to be fixed{f.agreed ? `. The agreed date was ${day(f.agreed.dueOn)}` : ""}</p>
                ) : f.agreed ? (
                  <p className={f.agreed.late ? "text-danger" : ""}>
                    {f.agreed.late ? "Late: agreed for" : "Agreed for"} {day(f.agreed.dueOn)}
                  </p>
                ) : (
                  <p className="text-cybermuted">No date agreed yet</p>
                )}
                {!f.fixed && f.workDue && <p className="text-warning">The work list says {day(f.workDue)}.</p>}
                {f.open && (
                  <div className="mt-2 space-y-2">
                    <p>
                      {f.open.fromTeam === asTeam ? `You suggested ${day(f.open.dueOn)}. Waiting for ${them}.` : `${asTeam ? "The customer" : "The testing team"} suggested ${day(f.open.dueOn)}.`}
                      {f.open.note && <span className="block whitespace-pre-line text-cybermuted">{f.open.note}</span>}
                    </p>
                    {f.open.fromTeam !== asTeam && (
                      <Button size="sm" disabled={busy} aria-label={`Agree to ${day(f.open.dueOn)} for ${f.title} on ${f.host}`} onClick={() => void act({ action: "agree", proposalIds: [f.open!.id] }, "Agreed.")}>
                        Agree to {day(f.open.dueOn)}
                      </Button>
                    )}
                  </div>
                )}
                {f.history.length > 1 && (
                  <details className="mt-2">
                    <summary className="cursor-pointer text-xs text-cybermuted">Every date so far ({f.history.length})</summary>
                    <ol className="mt-1 space-y-1 text-xs text-cybermuted">
                      {f.history.map((o) => (
                        <li key={o.id}>
                          {day(o.dueOn)}, suggested by {who(o)} on {day(o.offeredAt)}
                          {o.agreedAt ? `, agreed ${day(o.agreedAt)}` : ""}
                          {o.note && <span className="block whitespace-pre-line">{o.note}</span>}
                        </li>
                      ))}
                    </ol>
                  </details>
                )}
              </div>
            </div>
          </li>
        ))}
      </ul>
      {picked.length > 0 && (
        <form
          className="flex flex-wrap items-end gap-3"
          onSubmit={(e) => {
            e.preventDefault();
            void act({ action: "propose", findingIds: picked.map((f) => f.id), dueOn, note: note.trim() }, `Sent to ${them}.`);
          }}
        >
          <div>
            <Label htmlFor={`${ids}-day`}>Fix by</Label>
            <Input id={`${ids}-day`} type="date" required min={new Date().toISOString().slice(0, 10)} value={dueOn} onChange={(e) => setDueOn(e.target.value)} className="mt-1" />
          </div>
          <div className="min-w-56 flex-1">
            <Label htmlFor={`${ids}-note`}>{moving ? "Why is the date moving?" : "Note (optional)"}</Label>
            <Input id={`${ids}-note`} maxLength={500} required={moving} value={note} onChange={(e) => setNote(e.target.value)} className="mt-1" />
          </div>
          <Button type="submit" disabled={busy || !dueOn || (moving && !note.trim())}>
            Suggest this date for {picked.length}
          </Button>
        </form>
      )}
    </div>
  );
}
