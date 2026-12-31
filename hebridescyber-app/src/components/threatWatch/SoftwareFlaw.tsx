"use client";

// One known flaw of one part, and "doesn't affect us": why, and until when.
// Saying so sets the flaw aside; it never reads as fixed.
import { useId, useState } from "react";
import { Button } from "@/components/ui/button";
import { Input, Label } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { MAX_REVIEW_DAYS, PART_JUSTIFICATION_LABELS, dayFrom, type FlawStatement, type PlacedFlaw } from "@/lib/softwareFlawStatements";
import type { AffectedPart, SoftwareFlaw as Flaw } from "@/lib/softwareLists";
import { NOT_AFFECTED_JUSTIFICATIONS, VEX_DETAIL_MAX, VEX_DETAIL_MIN, type NotAffectedJustification } from "@/lib/threatWatch/vexJustifications";

const DEFAULT_REVIEW_DAYS = 90;
const day = (iso: string) => new Date(`${iso}T00:00:00Z`).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });

export type FlawCall = (method: "PUT" | "DELETE", body: unknown) => Promise<{ ok: boolean; statement?: FlawStatement; error?: string }>;

export function SoftwareFlaw({ part, flaw, placed, exploitedKnown, call, onSaid, onWithdrawn }: { part: AffectedPart; flaw: Flaw; placed: PlacedFlaw; exploitedKnown: boolean; /** null: may only read. */ call: FlawCall | null; onSaid: (s: FlawStatement) => void; onWithdrawn: (id: string) => void }) {
  const ids = useId();
  const { state, statement } = placed;
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [why, setWhy] = useState<NotAffectedJustification | "">("");
  const [detail, setDetail] = useState("");
  const [reviewOn, setReviewOn] = useState("");
  const name = flaw.cves[0] ?? flaw.id;
  const where = `${name} in ${part.n} ${part.v}`;

  function start() {
    setWhy(statement?.justification ?? "");
    setDetail(statement?.detail ?? "");
    setReviewOn(dayFrom(new Date(), DEFAULT_REVIEW_DAYS));
    setError(null);
    setOpen(true);
  }

  async function save(e: React.FormEvent) {
    e.preventDefault();
    if (!call) return;
    setBusy(true);
    setError(null);
    const r = await call("PUT", { e: part.e, n: part.n, v: part.v, flaw: flaw.id, justification: why, detail: detail.trim(), reviewOn });
    setBusy(false);
    if (!r.ok || !r.statement) return setError(r.error ?? "That couldn't be saved. Try again in a minute.");
    setOpen(false);
    onSaid(r.statement);
  }

  async function withdraw() {
    if (!statement || !call) return;
    setBusy(true);
    setError(null);
    const r = await call("DELETE", { statementId: statement.id });
    setBusy(false);
    if (!r.ok) return setError(r.error ?? "That couldn't be changed. Try again in a minute.");
    onWithdrawn(statement.id);
  }

  return (
    <li className="space-y-1">
      <div className="flex flex-wrap items-baseline gap-x-2">
        <span>
          <a href={`https://osv.dev/vulnerability/${encodeURIComponent(flaw.id)}`} target="_blank" rel="noopener noreferrer" className="font-mono text-neon hover:underline">
            {name}
            <span className="sr-only"> (opens in a new tab)</span>
          </a>{" "}
          <span className="text-cybermuted">{flaw.severity ?? "severity not known"}</span>
          {exploitedKnown && flaw.exploited && <span className="ml-1 font-semibold text-danger">being exploited</span>}
          {flaw.summary && <span className="text-cybertext/80">: {flaw.summary}</span>}
        </span>
        {call && !open && state !== "set_aside" && (
          <Button size="sm" variant="ghost" disabled={busy} aria-label={`${statement ? "Look again at" : "Doesn't affect us:"} ${where}`} onClick={start}>
            {statement ? "Look again" : "Doesn't affect us"}
          </Button>
        )}
        {call && !open && statement && (
          <Button size="sm" variant="ghost" disabled={busy} aria-label={`${state === "set_aside" ? "Count again" : "Clear the old answer for"} ${where}`} onClick={() => void withdraw()}>
            {state === "set_aside" ? "Count it again" : "Clear the old answer"}
          </Button>
        )}
      </div>
      {state === "review_due" && <p className="text-warning">This was set aside as not affecting you, to be looked at again by {day(statement!.review_on)}. That date has passed, so it counts again.</p>}
      {state === "now_exploited" && <p className="text-danger">Used in attacks since it was set aside as not affecting you, so it counts again.</p>}
      {statement && (
        <p className="break-words text-cybermuted">
          {state === "set_aside" ? `Set aside until ${day(statement.review_on)}. ` : ""}
          {PART_JUSTIFICATION_LABELS[statement.justification]}: {statement.detail}
        </p>
      )}
      {open && (
        <form onSubmit={save} className="max-w-xl space-y-3 rounded-lg border border-cyberborder p-3" aria-label={`Why ${where} doesn't affect you`}>
          <p className="text-cybermuted">This sets the flaw aside for this version only. It isn&apos;t a fix, and it counts again after the date you choose{flaw.exploited ? ". This flaw is already being used in attacks, so be sure." : ", or if the flaw starts being used in attacks."}</p>
          <div className="space-y-1">
            <Label htmlFor={`${ids}-why`}>Why it doesn&apos;t affect you</Label>
            <select
              id={`${ids}-why`}
              required
              value={why}
              onChange={(e) => setWhy(e.target.value as NotAffectedJustification | "")}
              className="flex h-9 w-full rounded-md border border-cyberborder bg-cyberbg px-2 text-sm text-cybertext focus-visible:border-neon focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-neon/40 max-md:h-11"
            >
              <option value="">Choose one</option>
              {NOT_AFFECTED_JUSTIFICATIONS.map((j) => (
                <option key={j} value={j}>
                  {PART_JUSTIFICATION_LABELS[j]}
                </option>
              ))}
            </select>
          </div>
          <div className="space-y-1">
            <Label htmlFor={`${ids}-detail`}>How you know</Label>
            <Textarea
              id={`${ids}-detail`}
              required
              minLength={VEX_DETAIL_MIN}
              maxLength={VEX_DETAIL_MAX}
              rows={2}
              value={detail}
              onChange={(e) => setDetail(e.target.value)}
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor={`${ids}-review`}>Look at it again by</Label>
            <Input id={`${ids}-review`} type="date" required min={dayFrom(new Date(), 1)} max={dayFrom(new Date(), MAX_REVIEW_DAYS)} value={reviewOn} onChange={(e) => setReviewOn(e.target.value)} className="max-w-48" />
          </div>
          <div className="flex flex-wrap gap-2">
            <Button type="submit" size="sm" disabled={busy}>
              {busy ? "Saving…" : "Set it aside"}
            </Button>
            <Button type="button" size="sm" variant="ghost" disabled={busy} onClick={() => setOpen(false)}>
              Cancel
            </Button>
          </div>
        </form>
      )}
      {error && (
        <p role="alert" className="text-danger">
          {error}
        </p>
      )}
    </li>
  );
}
