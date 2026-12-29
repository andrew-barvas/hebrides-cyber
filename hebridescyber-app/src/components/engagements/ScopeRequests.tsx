"use client";

// Adding a system to a test that is already authorised, or putting one back, for
// both screens (/api/engagements/<id>/scope-requests, migration 185): asking, the
// customer's signature, our approval, and every version of the scope since.
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Input, Label } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import type { ScopeRequestView, ScopeRequestsView, ScopeVersionView } from "@/lib/engagementScopeRequests";
import { formatWhen } from "@/lib/engagementStatus";
import { PartStatus } from "./PartStatus";
import { useEngagementPart } from "./useEngagementPart";

type Props = { engagementId: string; accessToken: string; asTeam?: boolean; /** Once a system has joined, so the page can load its scope again. */ onAdded: (message: string) => void | Promise<void> };

function statusText(r: ScopeRequestView, asTeam: boolean): string {
  const by = r.asker ?? (r.askedByCustomer ? "you" : "us");
  const asked = `Asked for by ${by}, ${formatWhen(r.askedAt)}.`;
  switch (r.status) {
    case "asked":
      return `${asked} ${asTeam ? "Waiting for the customer to sign." : "Waiting for you to read and sign."}`;
    case "signed":
      return `${asked} Signed ${formatWhen(r.signedAt)}. ${asTeam ? "Waiting for approval." : "Waiting for us to approve it."}`;
    case "approved":
      return `${asked} Signed ${formatWhen(r.signedAt)}. Approved ${formatWhen(r.decidedAt)}${r.approver ? ` by ${r.approver}` : ""}.`;
    case "refused":
      return `Refused ${formatWhen(r.decidedAt)}${r.note ? `: ${r.note}` : ""}`;
    case "withdrawn":
      return `Withdrawn ${formatWhen(r.decidedAt)}.`;
    case "lapsed":
      return "Not added: testing ended before it was approved.";
  }
}

function versionText(v: ScopeVersionView): string {
  const by = v.approver ? `, approved by ${v.approver}` : v.asker ? `, by ${v.asker}` : "";
  const what = v.kind === "authorised" ? "authorised with this scope" : `${v.host} ${v.kind === "added" ? "added" : v.kind === "put_back" ? "put back" : "taken out"}`;
  return `Version ${v.version}, ${formatWhen(v.at)}: ${what}${by}`;
}

export function ScopeRequests({ engagementId, accessToken, asTeam = false, onAdded }: Props) {
  const { data, failed, busy, error, notice, act } = useEngagementPart<ScopeRequestsView>(`/api/engagements/${engagementId}/scope-requests`, accessToken);
  const [asking, setAsking] = useState(false);
  const [host, setHost] = useState("");
  const [reason, setReason] = useState("");
  // The words that were ticked, so a tick never passes to words shown later.
  const [ticked, setTicked] = useState<string | null>(null);
  const [deciding, setDeciding] = useState<{ id: string; how: "approve" | "refuse" } | null>(null);
  const [note, setNote] = useState("");

  if (!data) return failed ? <p className="text-sm text-cybermuted">Requests to add a system couldn&apos;t be loaded. Refresh to try again.</p> : null;
  if (!data.canAsk && data.requests.length === 0 && data.versions.length === 0) return null;

  async function ask(e: React.FormEvent) {
    e.preventDefault();
    if (!(await act({ action: "ask", host: host.trim(), reason: reason.trim() }, asTeam ? "Asked for. We've emailed the customer to read and sign it." : "Asked for. Read the permission below and sign it."))) return;
    setAsking(false);
    setHost("");
    setReason("");
  }

  async function approve(r: ScopeRequestView) {
    if (!(await act({ action: "approve", requestId: r.id }, `${r.host} is now in the test.`))) return;
    setDeciding(null);
    await onAdded(`${r.host} is now in the test, and may be tested at the agreed times.`);
  }

  async function refuse(r: ScopeRequestView) {
    if (!(await act({ action: "refuse", requestId: r.id, note: note.trim() }, "Refused. We've told the customer."))) return;
    setDeciding(null);
    setNote("");
  }

  return (
    <div className="space-y-4 pt-2">
      <PartStatus failed={failed} error={error} notice={notice} />
      {data.canAsk && !asking && (
        <Button size="sm" variant="secondary" onClick={() => setAsking(true)}>
          Add a system
        </Button>
      )}
      {data.canAsk && asking && (
        <form className="max-w-xl space-y-3 rounded-md border border-cyberborder p-3 text-sm" onSubmit={(e) => void ask(e)}>
          <p>
            {asTeam
              ? "The customer must have proved they control it. Nothing is tested on it until they sign and an admin other than you approves."
              : "Add one you have proved is yours, or put back one that was taken out. Nothing is tested on it until you sign for it and we approve it."}
          </p>
          <div>
            <Label htmlFor="scope-add-host">System</Label>
            <Input id="scope-add-host" className="mt-1" list="scope-add-choices" required maxLength={253} autoComplete="off" placeholder="shop.example.com" value={host} onChange={(e) => setHost(e.target.value)} />
            <datalist id="scope-add-choices">
              {data.choices.map((c) => (
                <option key={c.host} value={c.host}>
                  {c.name ?? c.host}
                </option>
              ))}
            </datalist>
          </div>
          <div>
            <Label htmlFor="scope-add-reason">Why add it?</Label>
            <Textarea id="scope-add-reason" className="mt-1" required maxLength={500} rows={2} value={reason} onChange={(e) => setReason(e.target.value)} />
          </div>
          <div className="flex flex-wrap gap-2">
            <Button size="sm" type="submit" disabled={busy || !host.trim() || !reason.trim()}>
              Ask for it to be added
            </Button>
            <Button size="sm" type="button" variant="ghost" disabled={busy} onClick={() => setAsking(false)}>
              Cancel
            </Button>
          </div>
        </form>
      )}

      {data.requests.length > 0 && (
        <ul aria-label="Systems asked for" className="space-y-3">
          {data.requests.map((r) => (
            <li key={r.id} className="space-y-2 rounded-md border border-cyberborder p-3 text-sm">
              <p>
                <span className="break-all font-mono">{r.host}</span> <span className="text-cybermuted">({r.putBack ? "to put back" : "to add"})</span>
              </p>
              <p className="break-words">{r.reason}</p>
              <p className="break-words text-cybermuted">{statusText(r, asTeam)}</p>

              {!asTeam && r.status === "asked" && r.wording && (
                <>
                  <label className="flex max-w-2xl items-start gap-2">
                    <input type="checkbox" className="mt-1" checked={ticked === `${r.id} ${r.wording}`} onChange={(e) => setTicked(e.target.checked ? `${r.id} ${r.wording}` : null)} />
                    <span className="min-w-0 break-words">{r.wording}</span>
                  </label>
                  <Button size="sm" disabled={busy || ticked !== `${r.id} ${r.wording}`} aria-label={`Sign for ${r.host}`} onClick={() => void act({ action: "sign", requestId: r.id, agree: true, wording: r.wording }, "Signed. We'll check it and email you when it's decided.")}>
                    Sign
                  </Button>
                </>
              )}
              {!asTeam && (r.status === "asked" || r.status === "signed") && (
                <Button size="sm" variant="ghost" disabled={busy} aria-label={`Withdraw the request for ${r.host}`} onClick={() => void act({ action: "withdraw", requestId: r.id }, "Withdrawn. It stays out of the test.")}>
                  Withdraw
                </Button>
              )}

              {asTeam && r.status === "signed" && !r.canApprove && <p className="text-warning">You asked for this or signed it. Someone else has to approve this one.</p>}
              {asTeam && deciding?.id !== r.id && (r.status === "asked" || r.status === "signed") && (
                <div className="flex flex-wrap gap-2">
                  {r.canApprove && (
                    <Button size="sm" disabled={busy} aria-label={`Approve ${r.host}`} onClick={() => setDeciding({ id: r.id, how: "approve" })}>
                      Approve
                    </Button>
                  )}
                  <Button size="sm" variant="ghost" disabled={busy} aria-label={`Refuse ${r.host}`} onClick={() => setDeciding({ id: r.id, how: "refuse" })}>
                    Refuse
                  </Button>
                </div>
              )}
              {deciding?.id === r.id && deciding.how === "approve" && (
                <div className="space-y-2 border-t border-cyberborder pt-2">
                  <p>
                    <span className="break-all font-mono">{r.host}</span> {r.putBack ? "goes back into" : "joins"} the test and may be tested at the agreed times as soon as you approve. Nothing else changes. The customer signed:
                  </p>
                  <blockquote className="break-words border-l-2 border-cyberborder pl-3 text-cybermuted">{r.wording}</blockquote>
                  <div className="flex flex-wrap gap-2">
                    <Button size="sm" disabled={busy} onClick={() => void approve(r)}>
                      Yes, add it to the test
                    </Button>
                    <Button size="sm" variant="ghost" disabled={busy} onClick={() => setDeciding(null)}>
                      Cancel
                    </Button>
                  </div>
                </div>
              )}
              {deciding?.id === r.id && deciding.how === "refuse" && (
                <div className="space-y-2 border-t border-cyberborder pt-2">
                  <Label htmlFor={`scope-refuse-${r.id}`}>Why not? The customer sees this.</Label>
                  <Textarea id={`scope-refuse-${r.id}`} maxLength={500} rows={2} value={note} onChange={(e) => setNote(e.target.value)} />
                  <div className="flex flex-wrap gap-2">
                    <Button size="sm" variant="danger" disabled={busy || !note.trim()} onClick={() => void refuse(r)}>
                      Refuse it
                    </Button>
                    <Button size="sm" variant="ghost" disabled={busy} onClick={() => setDeciding(null)}>
                      Cancel
                    </Button>
                  </div>
                </div>
              )}
            </li>
          ))}
        </ul>
      )}

      {data.versions.length > 0 && (
        <details className="text-sm">
          <summary className="cursor-pointer">Every version of the scope ({data.versions.length})</summary>
          <ul aria-label="Versions of the scope" className="mt-2 space-y-2">
            {data.versions.map((v) => (
              <li key={v.version}>
                <p>{versionText(v)}</p>
                <p className="break-words text-cybermuted">
                  In scope: {v.inScope.join(", ") || "none"}
                  {v.excluded.length > 0 && `. Out of scope: ${v.excluded.join(", ")}`}
                  {v.takenOut.length > 0 && `. Taken out: ${v.takenOut.join(", ")}`}
                </p>
              </li>
            ))}
          </ul>
        </details>
      )}
    </div>
  );
}
