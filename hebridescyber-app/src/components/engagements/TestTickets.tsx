"use client";

// Tickets that follow this test's findings in the customer's own tracker: turning
// that on, and where each ticket has got to (/api/engagements/<id>/tickets,
// migration 204). Only the customer can change it.
import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import type { TestTicket, TestTickets as View } from "@/lib/engagementTickets";

const TRACKER = { jira: "Jira", linear: "Linear", github: "GitHub", servicenow: "ServiceNow" } as const;
const tickets = (n: number) => `${n} ticket${n === 1 ? "" : "s"}`;

function stateText(t: TestTicket): { label: string; more?: string } {
  switch (t.state) {
    case "ready":
      return { label: "Ticket closed: ready for retest", more: "It doesn't count as fixed until we test it again. You can ask for a retest once your report is published." };
    case "fixed":
      return { label: "Fixed: a retest confirmed it" };
    case "elsewhere":
      return { label: "Not followed", more: "This ticket isn't in the tracker you have connected now, so we can't see what happens to it." };
    case "unsure":
      return { label: "May have been made", more: "Your tracker didn't answer, so we don't know if it made this ticket. Look for it there. If you find it, there's nothing to do, but we can't follow it." };
    case "waiting":
      return { label: "Waiting to be made", more: t.failedAt ? "Your tracker didn't take it last time. We'll try again at our next check." : "We'll make it at our next check." };
    default:
      return { label: "Ticket open" };
  }
}

export function TestTickets({ engagementId, accessToken }: { engagementId: string; accessToken: string }) {
  const [view, setView] = useState<(View & { canChange: boolean }) | null>(null);
  const [failed, setFailed] = useState(false);
  const [asking, setAsking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const url = `/api/engagements/${engagementId}/tickets`;

  const load = useCallback(async () => {
    const r = await fetch(url, { headers: { Authorization: `Bearer ${accessToken}` } }).catch(() => null);
    setFailed(!r?.ok);
    if (r?.ok) setView((await r.json()) as View & { canChange: boolean });
  }, [url, accessToken]);
  useEffect(() => {
    void load();
  }, [load]);

  async function send(to: string, method: "PUT" | "POST", body: object) {
    setBusy(true);
    setError(null);
    const r = await fetch(to, { method, headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" }, body: JSON.stringify(body) }).catch(() => null);
    if (r?.ok) setAsking(false);
    else setError(((await r?.json().catch(() => null)) as { error?: string } | null)?.error ?? "That didn't go through. Try again.");
    await load();
    setBusy(false);
  }

  if (!view) return failed ? <p className="text-sm text-cybermuted">Tickets couldn&apos;t be loaded. Refresh to try again.</p> : null;
  const { on, tracker, toMake, canChange } = view;
  const where = tracker && `${TRACKER[tracker.provider]}${tracker.destination ? ` (${tracker.destination})` : ""}`;

  return (
    <div className="space-y-3 text-sm">
      {failed && <p className="text-warning">This may be out of date: it couldn&apos;t be loaded again.</p>}
      {error && (
        <Alert variant="danger" role="alert">
          {error}
        </Alert>
      )}
      <p>
        {on ? "On. " : "Off. "}
        {where ? (
          <>
            {on ? "Each finding we confirm gets one ticket in" : "When it's on, each finding we confirm gets one ticket in"} {where}, unless it&apos;s for information only.
          </>
        ) : (
          <>
            {on ? "No tracker is connected, so nothing is happening. Connect one under" : "To use this, connect a ticket tracker under"}{" "}
            <Link href="/dashboard/integrations" className="text-neon hover:underline">
              Integrations
            </Link>
            .
          </>
        )}
      </p>
      {tracker && (
        <ul className="list-disc space-y-1 pl-5 text-cybermuted">
          <li>When somebody closes a ticket, we email you so you can ask for a retest. We look regularly, so it can take a few hours.</li>
          <li>We add each retest&apos;s result to its ticket. {tracker.autoCloseEnabled ? "If it's fixed, we close the ticket too." : "Closing tickets for you is off under Integrations, so we leave them open."}</li>
          <li>Anyone who can see that tracker can read the ticket: the problem, the system it&apos;s on, why it matters and how to fix it. Our evidence isn&apos;t in it.</li>
        </ul>
      )}
      {canChange && on && (
        <Button size="sm" variant="secondary" disabled={busy} onClick={() => void send(url, "PUT", { on: false })}>
          Turn off tickets
        </Button>
      )}
      {canChange && !on && tracker && !asking && (
        <Button size="sm" variant="secondary" disabled={busy} onClick={() => setAsking(true)}>
          Turn on tickets
        </Button>
      )}
      {canChange && !on && tracker && asking && (
        <div className="space-y-2 rounded-md border border-cyberborder p-3">
          <p>{toMake > 0 ? `This makes ${tickets(toMake)} in ${where} now, for findings we have already confirmed.` : "There is nothing to make a ticket for yet."} Turning it off later doesn&apos;t remove any.</p>
          <div className="flex flex-wrap gap-2">
            <Button size="sm" disabled={busy} onClick={() => void send(url, "PUT", { on: true, making: toMake })}>
              {busy ? "Turning on…" : toMake > 0 ? `Make ${tickets(toMake)} and turn on` : "Turn on"}
            </Button>
            <Button size="sm" variant="ghost" disabled={busy} onClick={() => setAsking(false)}>
              Cancel
            </Button>
          </div>
        </div>
      )}
      {view.tickets.length > 0 && (
        <ul className="space-y-2">
          {view.tickets.map((t) => {
            const { label, more } = stateText(t);
            return (
              <li key={t.id} className="space-y-1 rounded-md border border-cyberborder p-3">
                <p className="font-medium">{t.title}</p>
                <p className="break-words text-cybermuted">{t.host}</p>
                <p>
                  <span>{on || t.state === "fixed" ? label : t.url ? "Has a ticket" : label}</span>
                  {t.url && (
                    <>
                      {" "}
                      <a href={t.url} target="_blank" rel="noopener noreferrer" className="break-all text-neon hover:underline">
                        {t.key}
                      </a>
                    </>
                  )}
                </p>
                {more && (on || t.state === "unsure") && <p className="text-cybermuted">{more}</p>}
                {t.state === "unsure" && canChange && (
                  <Button size="sm" variant="secondary" disabled={busy} onClick={() => void send("/api/work/ticket", "POST", { id: t.id })}>
                    It isn&apos;t there: make it again
                  </Button>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}
