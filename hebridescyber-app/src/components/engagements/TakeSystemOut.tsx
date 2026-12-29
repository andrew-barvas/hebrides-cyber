"use client";

// Takes one system out of a test that is already authorised, without stopping the
// rest (POST /api/engagements/<id>/take-out, migration 174). For the customer and
// for admins.
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";

type Props = { engagementId: string; host: string; accessToken: string; onDone: (message: string) => void | Promise<void> };

export function TakeSystemOut({ engagementId, host, accessToken, onDone }: Props) {
  const [asking, setAsking] = useState(false);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState<string | null>(null);

  const stillIn = (why = "It didn't go through.") => `${why} ${host} may still be tested. Try again, or stop all testing.`;

  async function takeOut() {
    setBusy(true);
    setFailed(null);
    try {
      const r = await fetch(`/api/engagements/${engagementId}/take-out`, {
        method: "POST",
        headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({ host, ...(reason.trim() ? { reason: reason.trim() } : {}) }),
      });
      if (!r.ok) {
        const body = (await r.json().catch(() => ({}))) as { error?: string };
        return setFailed(stillIn(body.error));
      }
      setAsking(false);
      await onDone(`${host} is out of the test. Anything running that could reach it stops within about half a minute.`);
    } catch {
      setFailed(stillIn());
    } finally {
      setBusy(false);
    }
  }

  if (!asking) {
    return (
      <Button size="sm" variant="ghost" aria-label={`Take ${host} out of the test`} onClick={() => setAsking(true)}>
        Take out
      </Button>
    );
  }
  const id = `take-out-${host}`;
  return (
    <div className="w-full space-y-2 text-sm">
      <p>
        Nothing more will be tested on <span className="break-all font-mono">{host}</span>, and any test sign-ins given to us for it are erased. The rest of the test carries on. Putting it back needs a new signature and our approval.
      </p>
      <Label htmlFor={id}>Reason (optional)</Label>
      <Textarea id={id} maxLength={500} rows={2} value={reason} onChange={(e) => setReason(e.target.value)} placeholder="For example: the shop is busy this week" />
      {failed && (
        <p role="alert" className="text-danger">
          {failed}
        </p>
      )}
      <div className="flex flex-wrap gap-2">
        <Button size="sm" variant="danger" disabled={busy} onClick={() => void takeOut()}>
          {busy ? "Taking it out…" : "Yes, take it out"}
        </Button>
        <Button size="sm" variant="ghost" disabled={busy} onClick={() => setAsking(false)}>
          Cancel
        </Button>
      </div>
    </div>
  );
}
