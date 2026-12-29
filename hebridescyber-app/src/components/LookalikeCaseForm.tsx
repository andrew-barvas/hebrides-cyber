"use client";

// Where one lookalike domain stands and who it was reported to
// (lookalikeCases.ts), saved through PATCH /api/lookalikes.
import { useId, useState } from "react";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { LOOKALIKE_CASE_LABELS, LOOKALIKE_CASE_STATUSES, LOOKALIKE_NOTE_MAX, LOOKALIKE_REPORT_LABELS, LOOKALIKE_REPORT_PLACES, type LookalikeCaseStatus } from "@/lib/lookalikeCases";

export type LookalikeCase = { case_status: LookalikeCaseStatus; reported_to: string[]; reported_at: string | null; case_note: string; case_updated_at: string | null; reopened_at: string | null };

export function LookalikeCaseForm({ token, domain, value, onSaved }: { token: string; domain: string; value: LookalikeCase; onSaved: (next: LookalikeCase) => void }) {
  const id = useId();
  const [status, setStatus] = useState(value.case_status);
  const [places, setPlaces] = useState<string[]>(value.reported_to);
  const [note, setNote] = useState(value.case_note);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);

  async function save(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setMessage(null);
    const r = await fetch("/api/lookalikes", {
      method: "PATCH",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      body: JSON.stringify({ domain, status, reportedTo: places, note }),
    }).catch(() => null);
    const body = (await r?.json().catch(() => null)) as { case?: LookalikeCase; error?: string } | null;
    setBusy(false);
    if (r?.ok && body?.case) {
      onSaved(body.case);
      setMessage({ ok: true, text: "Saved." });
    } else setMessage({ ok: false, text: body?.error ?? "That couldn't be saved. Try again in a minute." });
  }

  return (
    <form onSubmit={save} className="space-y-3 text-sm">
      <div className="space-y-1">
        <Label htmlFor={`${id}-status`}>Where it stands</Label>
        <select
          id={`${id}-status`}
          value={status}
          onChange={(e) => setStatus(e.target.value as LookalikeCaseStatus)}
          className="block h-10 w-full max-w-xs rounded-md border border-cyberborder bg-cyberbg px-3 text-cybertext focus-visible:border-neon focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-neon/40"
        >
          {LOOKALIKE_CASE_STATUSES.map((s) => (
            <option key={s} value={s}>
              {LOOKALIKE_CASE_LABELS[s]}
            </option>
          ))}
        </select>
        {status === "down" && <p className="text-xs text-cybermuted">If a new certificate is issued for it after this, we&apos;ll put it back on your list and tell you, as long as lookalike alerts are on.</p>}
      </div>
      <fieldset>
        <legend className="font-medium text-cybertext">Who you&apos;ve reported it to</legend>
        <div className="mt-1 flex flex-wrap gap-x-5 gap-y-1">
          {LOOKALIKE_REPORT_PLACES.map((p) => (
            <label key={p} className="inline-flex min-h-6 items-center gap-2 text-cybertext max-md:min-h-11">
              <input type="checkbox" className="size-4 accent-neon" checked={places.includes(p)} onChange={(e) => setPlaces((now) => (e.target.checked ? [...now, p] : now.filter((x) => x !== p)))} />
              {LOOKALIKE_REPORT_LABELS[p]}
            </label>
          ))}
        </div>
      </fieldset>
      <div className="space-y-1">
        <Label htmlFor={`${id}-note`}>Note</Label>
        <Textarea id={`${id}-note`} rows={2} maxLength={LOOKALIKE_NOTE_MAX} value={note} onChange={(e) => setNote(e.target.value)} placeholder="A case number, or what they said" />
      </div>
      <div className="flex flex-wrap items-center gap-3">
        <Button type="submit" size="sm" disabled={busy}>
          {busy ? "Saving…" : "Save"}
        </Button>
        {message && (
          <p role={message.ok ? "status" : "alert"} className={message.ok ? "text-cybermuted" : "text-danger"}>
            {message.text}
          </p>
        )}
      </div>
    </form>
  );
}
