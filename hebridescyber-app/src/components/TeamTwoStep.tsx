"use client";

import { useState } from "react";

const DAYS = [
  [14, "in 14 days"],
  [30, "in 30 days"],
  [7, "in 7 days"],
  [0, "straight away"],
] as const;
const day = (iso: string) => new Date(iso).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric" });

/** The owner's switch: everyone on the team needs two-factor sign-in, from a date (PATCH /api/team). */
export default function TeamTwoStep({ token, readAt, from, waiting, onChange }: { token: string; readAt: number; from: string | null; waiting: number; onChange: () => Promise<void> }) {
  const [days, setDays] = useState(14);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);

  async function save(twoStepDays: number | null) {
    setBusy(true);
    setError(null);
    setMessage(null);
    try {
      const res = await fetch("/api/team", {
        method: "PATCH",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ two_step_days: twoStepDays }),
      });
      const body = (await res.json().catch(() => ({}))) as { error?: string; told?: number; waiting?: number };
      if (!res.ok) throw new Error(body.error ?? "Could not change this. Try again.");
      if (body.waiting) setMessage(`We emailed ${body.told} of the ${body.waiting} still to set it up.`);
      await onChange();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  const started = from !== null && Date.parse(from) <= readAt;
  return (
    <div className="mt-5 border-t border-cyberborder pt-5">
      <h3 className="text-sm font-semibold text-cybertext">Two-factor sign-in for the team</h3>
      {from === null ? (
        <>
          <p className="mt-1 text-xs text-cybermuted">
            Ask everyone on the team to use an authenticator app. After the date, members without one can&apos;t see your scans or reports until they set it up. You need it on your own account first.
          </p>
          <div className="mt-3 flex flex-wrap items-center gap-2">
            <label htmlFor="two-step-days" className="text-sm text-cybertext">Needed</label>
            <select id="two-step-days" value={days} onChange={(e) => setDays(Number(e.target.value))} className="rounded-md border border-cyberborder bg-cyberbg px-3 py-2 text-sm text-cybertext">
              {DAYS.map(([d, label]) => (
                <option key={d} value={d}>{label}</option>
              ))}
            </select>
            <button type="button" disabled={busy} onClick={() => save(days)} className="rounded-md bg-neon px-4 py-2 text-sm font-semibold text-cyberbg hover:opacity-90 disabled:opacity-40">
              Require it
            </button>
          </div>
        </>
      ) : (
        <>
          <p className="mt-1 text-sm text-cybertext">
            Required {started ? "since" : "from"} {day(from)}.{" "}
            {waiting === 0 ? "Everyone on the team has it." : `${waiting} still to set it up${started ? ", and can't see your scans until they do" : ""}.`}
          </p>
          <button type="button" disabled={busy} onClick={() => save(null)} className="mt-2 min-h-6 text-xs font-semibold text-danger hover:underline disabled:opacity-40 max-md:min-h-11">
            Stop requiring it
          </button>
        </>
      )}
      {message && <p role="status" className="mt-2 text-xs text-neon">{message}</p>}
      {error && <p role="alert" className="mt-2 text-xs text-danger">{error}</p>}
    </div>
  );
}
