"use client";

// The most requests a second we may send to each system in a test, and changing it
// (PUT /api/engagements/<id>/speed-limit, migration 194). For the customer, who may
// only bring one in or lower it, and for admins (asTeam).
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Input, Label } from "@/components/ui/input";
import type { EngagementState } from "@/lib/exploitability/types";
import { isPerSecond, speedText } from "@/lib/speedLimit";
import { toolsUnderALimit } from "@/lib/checkGaps";

type Props = { engagementId: string; state: EngagementState; perSecond: number | null; accessToken: string; asTeam?: boolean; onDone: (message: string) => void | Promise<void> };

const sentence = (n: number) => `${speedText(n).replace(/^n/, "N")}.`;

export function SpeedLimit({ engagementId, state, perSecond, accessToken, asTeam, onDone }: Props) {
  const [value, setValue] = useState("");
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState<string | null>(null);

  const running = state === "authorised" || state === "in_window";
  const open = running || state === "booked" || state === "scoped";
  const onlyLower = running || !asTeam;
  const wanted = Number(value);
  const usable = value.trim() !== "" && isPerSecond(wanted) && wanted !== perSecond && !(onlyLower && perSecond !== null && wanted > perSecond);
  const id = `speed-limit-${engagementId}`;

  async function save(next: number | null) {
    setBusy(true);
    setFailed(null);
    const unchanged = (why = "It didn't go through.") => setFailed(`${why} The limit hasn't changed. Try again, or stop all testing.`);
    try {
      const r = await fetch(`/api/engagements/${engagementId}/speed-limit`, {
        method: "PUT",
        headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({ perSecond: next }),
      });
      if (!r.ok) return unchanged(((await r.json().catch(() => ({}))) as { error?: string }).error);
      setValue("");
      if (next === null) return await onDone("There is no speed limit now.");
      await onDone(`The speed limit is now ${next} request${next === 1 ? "" : "s"} a second.${running ? " An automated run in progress stops within about half a minute, and has to be started again." : ""}`);
    } catch {
      unchanged();
    } finally {
      setBusy(false);
    }
  }

  const { run, not } = toolsUnderALimit(perSecond);
  return (
    <div className="space-y-2 text-sm">
      <p>{perSecond === null ? "No speed limit is set." : sentence(perSecond)}</p>
      {perSecond !== null && <p className="text-cybermuted">Our automated tests are held to this, one at a time. Tools that can&apos;t be held to it don&apos;t run, and the report lists them.{run.length > 0 ? "" : " At the moment that is all of our attack tools."} It can&apos;t hold back what a person sends by hand, but every tester is shown it.</p>}
      {(open || perSecond !== null) && (
        <>
          {run.length > 0 && <p className="text-cybermuted">Attack tools that can run at {perSecond === null ? "up to 50 requests a second" : "this speed"}: {run.join(", ")}.</p>}
          <details className="text-cybermuted">
            <summary className="cursor-pointer">Which tools a limit leaves out</summary>
            <p>Don&apos;t run with a limit this low, or at all: {not.join(", ")}.</p>
          </details>
        </>
      )}
      {open && <p className="text-cybermuted">A low limit makes the test slower, and may leave some checks unfinished. The report says which.</p>}
      {open && (
        <>
          <p className="text-cybermuted">
            {asTeam && !running
              ? "It becomes part of what the customer signs. If they have already signed, raising or removing it means they sign again."
              : perSecond === null
                ? "You can set one at any time without signing again. After that it can only be lowered."
                : "You can lower it at any time without signing again. It can't be raised here."}
          </p>
          <div className="flex flex-wrap items-end gap-2">
            <div className="space-y-1">
              <Label htmlFor={id}>Requests a second, 1 to 50</Label>
              <Input id={id} type="number" inputMode="numeric" min={1} max={50} step={1} value={value} onChange={(e) => setValue(e.target.value)} className="w-40" />
            </div>
            <Button size="sm" variant="secondary" disabled={busy || !usable} onClick={() => void save(wanted)}>
              {busy ? "Saving…" : "Save speed limit"}
            </Button>
            {!onlyLower && perSecond !== null && (
              <Button size="sm" variant="ghost" disabled={busy} onClick={() => void save(null)}>
                Remove the limit
              </Button>
            )}
          </div>
        </>
      )}
      {failed && (
        <p role="alert" className="text-danger">
          {failed}
        </p>
      )}
    </div>
  );
}
