"use client";

// Pauses a test, or restarts it (/api/engagements/<id>/pause, migration 195). For
// the customer, for admins, and for a tester, who can only pause. The server
// decides who may; this only shows the right button.
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { PAUSE_EFFECT, type Pause } from "@/lib/engagementPauseRules";
import { formatWhen, type TestingNow } from "@/lib/engagementStatus";

type Props = { engagementId: string; accessToken: string; pauses: readonly Pause[]; as: "customer" | "admin" | "tester"; onDone: (message: string) => void | Promise<void> };

export function PauseTesting({ engagementId, accessToken, pauses, as, onDone }: Props) {
  const [asking, setAsking] = useState(false);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState<string | null>(null);

  const side = as === "customer" ? "customer" : "team";
  const mine = pauses.find((p) => p.by === side);
  const own = mine !== undefined;
  const theirs = pauses.some((p) => p.by !== side);
  const whose = (by: Pause["by"]) => (by === "customer" ? (as === "customer" ? "You" : "The customer") : as === "customer" ? "We" : "Our team");

  async function send(method: "POST" | "DELETE") {
    setBusy(true);
    setFailed(null);
    const pausing = method === "POST";
    try {
      const r = await fetch(`/api/engagements/${engagementId}/pause${!pausing && mine ? `?seen=${encodeURIComponent(mine.at)}` : ""}`, {
        method,
        headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" },
        ...(pausing ? { body: JSON.stringify(reason.trim() ? { reason: reason.trim() } : {}) } : {}),
      });
      const body = (await r.json().catch(() => ({}))) as { error?: string; pauses?: Pause[]; testingNow?: TestingNow | null };
      if (!r.ok) return setFailed(`${body.error ?? "It didn't go through."}${pausing ? " Testing isn't paused. Try again, or stop it." : ""}`);
      setAsking(false);
      setReason("");
      if (pausing) return await onDone(`Testing is paused. ${PAUSE_EFFECT}`);
      if (body.pauses?.length) return await onDone(as === "customer" ? "Your pause is lifted, but we have paused testing too, so it stays paused." : "Our pause is lifted, but the customer has paused testing too, so it stays paused.");
      await onDone(body.testingNow && !body.testingNow.allowed ? `The pause is lifted. Testing still can't run now: ${body.testingNow.why}.` : "The pause is lifted. Testing may run again during the agreed times.");
    } catch {
      setFailed(pausing ? "It didn't go through. Testing isn't paused. Try again, or stop it." : "It didn't go through. Testing is still paused. Try again.");
    } finally {
      setBusy(false);
    }
  }

  const id = `pause-reason-${engagementId}`;
  return (
    <div className="space-y-3 text-sm">
      {pauses.map((p) => (
        <p key={p.by} className="break-words font-semibold text-warning">
          {whose(p.by)} paused testing on {formatWhen(p.at)}
          {p.reason ? `: ${p.reason}` : "."}
        </p>
      ))}
      {failed && (
        <p role="alert" className="text-danger">
          {failed}
        </p>
      )}
      {own && as !== "tester" && (
        <Button variant="secondary" disabled={busy} onClick={() => void send("DELETE")}>
          {busy ? "Restarting…" : "Restart testing"}
        </Button>
      )}
      {own && as === "tester" && <p>Only an admin can restart it. Send them a message when it is safe to carry on.</p>}
      {!own && theirs && <p>{as === "customer" ? "Only we can lift this one. You can add your own pause, and testing then waits for both." : "Only the customer can lift this one."}</p>}
      {!own && !asking && (
        <Button variant="secondary" onClick={() => setAsking(true)}>
          Pause testing
        </Button>
      )}
      {!own && asking && (
        <div className="max-w-md space-y-2">
          <p>
            {PAUSE_EFFECT} {as === "tester" ? "Only an admin can restart it." : ""}
          </p>
          <Label htmlFor={id}>{as === "customer" ? "Reason (optional)" : "Reason (optional, the customer sees this)"}</Label>
          <Textarea id={id} maxLength={500} rows={2} value={reason} onChange={(e) => setReason(e.target.value)} placeholder="For example: we are releasing a new version today" />
          <div className="flex flex-wrap gap-2">
            <Button disabled={busy} onClick={() => void send("POST")}>
              {busy ? "Pausing…" : "Yes, pause testing"}
            </Button>
            <Button variant="ghost" disabled={busy} onClick={() => setAsking(false)}>
              Cancel
            </Button>
          </div>
        </div>
      )}
    </div>
  );
}
