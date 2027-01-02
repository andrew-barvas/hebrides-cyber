"use client";

import { useCallback, useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import WebhookDeliveries from "./WebhookDeliveries";
import { offeredEvents, type WebhookEventType } from "@/lib/threatWatch/alertRouting";

// The events a webhook can receive (migrations 094, 153, 169 and 211). Threat Watch events are
// Pro and up, and the engagement ones are shown to an account with an engagement.
const EVENTS: Array<{ id: WebhookEventType; label: string }> = [
  { id: "scan.completed", label: "Scan completed" },
  { id: "scan.failed", label: "Scan failed" },
  { id: "findings.new", label: "New findings" },
  { id: "threat.published", label: "New threats for your saved searches" },
  { id: "threat.exposure.opened", label: "Threat Watch: newly exposed" },
  { id: "threat.exposure.changed", label: "Threat Watch: exposure changed" },
  { id: "threat.exposure.resolved", label: "Threat Watch: exposure resolved" },
  { id: "engagement.finding_confirmed", label: "Penetration test: finding confirmed" },
  { id: "engagement.report_published", label: "Penetration test: report published" },
  { id: "engagement.retest_recorded", label: "Penetration test: retest result recorded" },
];

type Webhook = {
  id: string;
  name: string | null;
  /** Without the part that lets anyone post to it. */
  url: string;
  /** Set for a chat channel, which gets a readable message instead of the event. */
  kind?: "slack" | "teams" | null;
  events?: string[];
  failure_count: number;
  last_success_at: string | null;
  last_failure_at: string | null;
  last_error?: string | null;
  disabled_at: string | null;
  created_at: string;
  /** When a new signing secret was made that isn't in use yet (migration 203). */
  next_secret_at?: string | null;
};

const CHANNEL = { slack: "Slack channel", teams: "Microsoft Teams channel" } as const;
const nameOf = (w: Webhook) => w.name ?? (w.kind ? CHANNEL[w.kind] : w.url);

export default function Webhooks({ token }: { token: string }) {
  const [webhooks, setWebhooks] = useState<Webhook[]>([]);
  const [loading, setLoading] = useState(true);
  const [url, setUrl] = useState("");
  const [name, setName] = useState("");
  const [creating, setCreating] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // Held in component state only, never persisted — the server won't return
  // it again after creation, so it's shown once and lost on navigation.
  const [freshSecret, setFreshSecret] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [events, setEvents] = useState<string[]>(["scan.completed"]);
  /** The account has an engagement, so its events are offered. */
  const [engagements, setEngagements] = useState(false);
  /** What happened to one webhook, shown beside it. */
  const [rowNote, setRowNote] = useState<{ id: string; ok: boolean; text: string } | null>(null);
  const [removedNote, setRemovedNote] = useState<string | null>(null);
  const [confirming, setConfirming] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [openDeliveries, setOpenDeliveries] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const res = await fetch("/api/webhooks", { headers: { Authorization: `Bearer ${token}` } });
      const body = await res.json();
      if (!res.ok) throw new Error(body.error ?? "Could not load webhooks");
      setWebhooks(body.webhooks ?? []);
      setEngagements(body.engagement_options === true);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, [token]);

  useEffect(() => {
    load();
  }, [load]);

  async function create(e: React.FormEvent) {
    e.preventDefault();
    setCreating(true);
    setError(null);
    try {
      const res = await fetch("/api/webhooks", {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ url, name, events }),
      });
      const body = await res.json();
      if (!res.ok) throw new Error(body.error ?? "Could not create webhook");
      setFreshSecret(body.secret);
      setUrl("");
      setName("");
      await load();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setCreating(false);
    }
  }

  async function setWebhookEvents(id: string, next: string[]) {
    if (next.length === 0) return;
    setError(null);
    try {
      const res = await fetch("/api/webhooks", {
        method: "PATCH",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ id, events: next }),
      });
      const body = await res.json();
      if (!res.ok) throw new Error(body.error ?? "Could not change the events");
      await load();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  async function act(w: Webhook, run: () => Promise<void>) {
    setBusy(w.id);
    setRowNote(null);
    setRemovedNote(null);
    try {
      await run();
    } catch (err) {
      setRowNote({ id: w.id, ok: false, text: (err as Error).message });
    } finally {
      setBusy(null);
    }
  }

  const remove = (w: Webhook) =>
    act(w, async () => {
      const res = await fetch(`/api/webhooks?id=${encodeURIComponent(w.id)}`, { method: "DELETE", headers: { Authorization: `Bearer ${token}` } });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(body.error ?? "Could not remove webhook");
      setConfirming(null);
      setRemovedNote(`Removed ${nameOf(w)}.`);
      await load();
    });

  const sendTest = (w: Webhook) =>
    act(w, async () => {
      const res = await fetch("/api/webhooks/test", {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ id: w.id }),
      });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(body.error ?? "The test could not be sent");
      // Teams accepts a message before posting it, so only the channel shows that it arrived.
      setRowNote({ id: w.id, ok: true, text: `Test sent${body.turned_on ? ", and it's back on" : ""}.${w.kind ? " Check that the message appears in the channel." : ""}` });
      await load();
    });

  const post = async (path: string, body: Record<string, unknown>) => {
    const res = await fetch(path, { method: "POST", headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" }, body: JSON.stringify(body) });
    const answer = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(answer.error ?? "That didn't work. Try again.");
    return answer as { secret?: string };
  };

  const secretStep = (w: Webhook, step: "prepare" | "switch" | "cancel") =>
    act(w, async () => {
      const { secret } = await post("/api/webhooks/secret", { id: w.id, step });
      if (secret) {
        setFreshSecret(secret);
        setCopied(false);
      }
      setRowNote({
        id: w.id,
        ok: true,
        text: { prepare: "New secret made. Copy it from the top of this list.", switch: "Switched. Everything from now on is signed with the new secret.", cancel: "Cancelled. The webhook keeps its old secret." }[step],
      });
      await load();
    });

  const testNewSecret = (w: Webhook) =>
    act(w, async () => {
      await post("/api/webhooks/test", { id: w.id, new_secret: true });
      setRowNote({ id: w.id, ok: true, text: "Test sent, signed with the new secret, and your endpoint accepted it." });
    });

  async function copySecret() {
    if (!freshSecret) return;
    await navigator.clipboard.writeText(freshSecret);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  }

  const offered: readonly string[] = offeredEvents(engagements);
  /** One a webhook already has is always shown, so it can be taken away. */
  const eventsFor = (current: readonly string[]) => EVENTS.filter((ev) => offered.includes(ev.id) || current.includes(ev.id));

  return (
    <section className="rounded-xl border border-cyberborder bg-cyberpanel p-5">
      <h2 className="mb-4 font-mono text-xs text-cybermuted uppercase tracking-wide">// webhooks</h2>

      <p className="mb-4 text-xs text-cybertext/50 leading-relaxed">
        Get a signed POST when a scan completes, fails or finds something new, instead of polling{" "}
        <code className="font-mono text-neon/70">GET /api/v1/scans/{"{id}"}</code>. Payloads are
        signed with the secret below via an <code className="font-mono text-neon/70">hc-signature</code> header.
        Scan completed is sent straight away, and the other events a little later. Anything your endpoint doesn&apos;t accept is sent again, up to six attempts over most of a day. Every event carries <code className="font-mono text-neon/70">hc-delivery-id</code> and{" "}
        <code className="font-mono text-neon/70">hc-event-id</code> headers so you can ignore repeats.
      </p>
      <p className="mb-4 text-xs text-cybertext/50 leading-relaxed">
        Paste a Slack or Microsoft Teams link instead and we post a readable message to that channel. Add as many channels as you need, each with its own events.
      </p>

      {freshSecret && (
        <div className="mb-4 rounded-lg border border-neon/30 bg-neon/10 p-4">
          <p className="mb-2 text-xs font-semibold text-neon">
            Copy this signing secret now — it won&apos;t be shown again.
          </p>
          <div className="flex flex-wrap items-center gap-2">
            <code className="flex-1 break-all rounded-sm border border-cyberborder bg-cyberbg px-2 py-1.5 font-mono text-xs text-neon">
              {freshSecret}
            </code>
            <button
              onClick={copySecret}
              className="rounded-md border border-neon/40 px-3 py-1.5 text-xs font-medium text-neon hover:bg-neon/10 transition-colors"
            >
              {copied ? "Copied" : "Copy"}
            </button>
          </div>
          <button
            onClick={() => setFreshSecret(null)}
            className="mt-3 text-xs text-cybermuted hover:text-cybertext/70"
          >
            I&apos;ve saved it — dismiss
          </button>
        </div>
      )}

      {error && <p className="mb-3 text-xs text-red-400" role="alert">{error}</p>}

      <form onSubmit={create} className="mb-4 flex flex-wrap gap-2">
        <input
          type="url"
          required
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          placeholder="https://your-server.example.com/webhooks/hebrides"
          className="min-w-0 w-full sm:min-w-[240px] flex-1 rounded-md border border-cyberborder bg-cyberbg px-3 py-2 text-sm text-cybertext placeholder-cybertext/30 focus:border-neon focus:outline-hidden transition-colors"
        />
        <input
          type="text"
          maxLength={60}
          value={name}
          onChange={(e) => setName(e.target.value)}
          placeholder="Label (optional)"
          className="min-w-0 w-full sm:min-w-[140px] sm:w-auto rounded-md border border-cyberborder bg-cyberbg px-3 py-2 text-sm text-cybertext placeholder-cybertext/30 focus:border-neon focus:outline-hidden transition-colors"
        />
        <button
          type="submit"
          disabled={creating || !url.trim()}
          className="rounded-md bg-neon px-4 py-2 text-sm font-semibold text-cyberbg shadow-glowsm hover:opacity-90 disabled:opacity-40 transition-opacity"
        >
          {creating ? "Creating…" : "Add webhook"}
        </button>
        <fieldset className="flex w-full flex-wrap gap-3" aria-label="Events to send">
          {eventsFor(events).map((ev) => (
            <label key={ev.id} className="flex items-center gap-1 text-xs text-cybertext/70">
              <input
                type="checkbox"
                checked={events.includes(ev.id)}
                onChange={(e) => setEvents((cur) => (e.target.checked ? [...cur, ev.id] : cur.filter((x) => x !== ev.id)))}
              />
              {ev.label}
            </label>
          ))}
        </fieldset>
      </form>

      {removedNote && <p className="mb-3 text-xs text-neon" role="status">{removedNote}</p>}

      {loading ? (
        <p className="font-mono text-xs text-cybermuted">// loading…</p>
      ) : webhooks.length === 0 ? (
        <p className="text-xs text-cybermuted">No webhooks configured.</p>
      ) : (
        <ul className="divide-y divide-cyberborder rounded-lg border border-cyberborder">
          {webhooks.map((w) => (
            <li key={w.id} className="flex flex-wrap items-center justify-between gap-2 p-3">
              <div className="min-w-0">
                <p className="text-sm font-medium text-cybertext/80 break-all">
                  {w.name ? `${w.name} — ` : ""}
                  {w.kind ? <span>{CHANNEL[w.kind]}</span> : w.url}
                </p>
                {w.kind && <p className="break-all font-mono text-xs text-cybermuted">{w.url}</p>}
                <p className="font-mono text-xs text-cybermuted">
                  {w.disabled_at ? (
                    <span className="text-danger">
                      disabled after {w.failure_count} failed deliveries
                    </span>
                  ) : w.last_success_at ? (
                    `last delivered ${new Date(w.last_success_at).toLocaleDateString("en-GB")}`
                  ) : w.last_failure_at ? (
                    <span className="text-amber-400/80">
                      last delivery failed {new Date(w.last_failure_at).toLocaleDateString("en-GB")}
                    </span>
                  ) : (
                    "not yet triggered"
                  )}
                </p>
                {w.last_error && <p className="text-xs text-danger">Last problem: {w.last_error}</p>}
                <div className="mt-1 flex flex-wrap gap-3">
                  {eventsFor(w.events ?? []).map((ev) => {
                    const current = w.events ?? ["scan.completed"];
                    const on = current.includes(ev.id);
                    return (
                      <label key={ev.id} className="flex items-center gap-1 text-xs text-cybermuted">
                        <input
                          type="checkbox"
                          checked={on}
                          disabled={on && current.length === 1}
                          onChange={() => setWebhookEvents(w.id, on ? current.filter((x) => x !== ev.id) : [...current, ev.id])}
                        />
                        {ev.label}
                      </label>
                    );
                  })}
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-3">
                <button
                  onClick={() => void sendTest(w)}
                  disabled={busy === w.id}
                  className="text-xs text-cybermuted hover:text-neon disabled:opacity-40 transition-colors"
                >
                  {busy === w.id && confirming !== w.id ? "Sending…" : w.disabled_at ? "Test and turn back on" : "Send test"}
                </button>
                <button
                  onClick={() => setOpenDeliveries(openDeliveries === w.id ? null : w.id)}
                  className="text-xs text-cybermuted hover:text-neon transition-colors"
                >
                  {openDeliveries === w.id ? "Hide deliveries" : "Deliveries"}
                </button>
                {!w.kind && !w.next_secret_at && (
                  <button
                    onClick={() => void secretStep(w, "prepare")}
                    disabled={busy === w.id}
                    className="text-xs text-cybermuted hover:text-neon disabled:opacity-40 transition-colors"
                  >
                    New secret
                  </button>
                )}
                {confirming === w.id ? (
                  <>
                    <button onClick={() => void remove(w)} disabled={busy === w.id} className="text-xs font-semibold text-danger hover:underline disabled:opacity-40">
                      {busy === w.id ? "Removing…" : "Yes, remove"}
                    </button>
                    <button onClick={() => setConfirming(null)} disabled={busy === w.id} className="text-xs text-cybermuted hover:text-neon transition-colors">
                      Keep it
                    </button>
                  </>
                ) : (
                  <button onClick={() => setConfirming(w.id)} disabled={busy === w.id} className="text-xs text-cybermuted hover:text-danger disabled:opacity-40 transition-colors">
                    Remove
                  </button>
                )}
              </div>
              {w.next_secret_at && (
                <div className="w-full space-y-2 rounded-md border border-cyberborder bg-cyberbg p-3">
                  <p className="text-xs leading-relaxed text-cybertext/70">
                    A new secret was made on {new Date(w.next_secret_at).toLocaleDateString("en-GB")} and isn&apos;t in use yet. Set your endpoint to accept either secret, test it, then switch. If the old secret has leaked, switch straight away.
                  </p>
                  <div className="flex flex-wrap gap-2">
                    <Button size="sm" variant="secondary" onClick={() => void testNewSecret(w)} disabled={busy === w.id}>Send test with the new secret</Button>
                    <Button size="sm" onClick={() => void secretStep(w, "switch")} disabled={busy === w.id}>Switch to the new secret</Button>
                    <Button size="sm" variant="ghost" onClick={() => void secretStep(w, "cancel")} disabled={busy === w.id}>Cancel the new secret</Button>
                  </div>
                </div>
              )}
              {rowNote?.id === w.id && (
                <p className={`w-full text-xs ${rowNote.ok ? "text-neon" : "text-danger"}`} role={rowNote.ok ? "status" : "alert"}>
                  {rowNote.text}
                </p>
              )}
              {openDeliveries === w.id && (
                <div className="w-full">
                  <WebhookDeliveries token={token} webhookId={w.id} />
                </div>
              )}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
