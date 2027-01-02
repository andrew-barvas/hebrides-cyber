"use client";

// Every event, but a scan.completed only if it had to be queued: the last 30 days of queued deliveries to one webhook (docs/THREAT-WATCH.md
// §7.3): status, response code, attempts, and a Redeliver button.
import { useCallback, useEffect, useState } from "react";

type Delivery = {
  id: string;
  event_id: string;
  event_type: string;
  status: "pending" | "delivering" | "succeeded" | "dead";
  attempt: number;
  next_attempt_at: string;
  response_code: number | null;
  error: string | null;
  created_at: string;
  delivered_at: string | null;
};

const STATUS_TEXT: Record<Delivery["status"], string> = {
  pending: "Waiting to retry",
  delivering: "Sending",
  succeeded: "Delivered",
  dead: "Failed, gave up",
};

const when = (iso: string) => new Date(iso).toLocaleString("en-GB", { dateStyle: "short", timeStyle: "short" });

export default function WebhookDeliveries({ token, webhookId }: { token: string; webhookId: string }) {
  const [deliveries, setDeliveries] = useState<Delivery[] | null>(null);
  const [failedOnly, setFailedOnly] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);

  const load = useCallback(async () => {
    setError(null);
    try {
      const qs = new URLSearchParams({ webhook_id: webhookId, ...(failedOnly ? { status: "dead" } : {}) });
      const res = await fetch(`/api/webhooks/deliveries?${qs}`, { headers: { Authorization: `Bearer ${token}` } });
      const body = await res.json();
      if (!res.ok) throw new Error(body.error ?? "Could not load deliveries");
      setDeliveries(body.deliveries ?? []);
    } catch (err) {
      setError((err as Error).message);
    }
  }, [token, webhookId, failedOnly]);

  useEffect(() => {
    load();
  }, [load]);

  async function redeliver(id: string) {
    setBusy(id);
    setError(null);
    try {
      const res = await fetch("/api/webhooks/deliveries", {
        method: "POST",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ id }),
      });
      const body = await res.json();
      if (!res.ok) throw new Error(body.error ?? "Could not redeliver");
      await load();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(null);
    }
  }

  return (
    <div className="mt-2 rounded-md border border-cyberborder bg-cyberbg p-3">
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
        <p className="font-mono text-xs text-cybermuted">Queued deliveries, last 30 days</p>
        <label className="flex items-center gap-1 text-xs text-cybermuted">
          <input type="checkbox" checked={failedOnly} onChange={(e) => setFailedOnly(e.target.checked)} />
          Failed only
        </label>
      </div>
      {error && <p className="mb-2 text-xs text-danger" role="alert">{error}</p>}
      {deliveries === null ? (
        <p className="font-mono text-xs text-cybermuted">// loading…</p>
      ) : deliveries.length === 0 ? (
        <p className="text-xs text-cybermuted">No deliveries.</p>
      ) : (
        <ul className="divide-y divide-cyberborder">
          {deliveries.map((d) => (
            <li key={d.id} className="flex flex-wrap items-center justify-between gap-2 py-2">
              <div className="min-w-0">
                <p className="text-xs text-cybertext/80">
                  <span className="font-mono">{d.event_type}</span> · {when(d.created_at)}
                </p>
                <p className={`font-mono text-xs ${d.status === "dead" ? "text-danger" : d.status === "succeeded" ? "text-cybermuted" : "text-warning"}`}>
                  {STATUS_TEXT[d.status]}
                  {d.response_code !== null ? ` · HTTP ${d.response_code}` : ""}
                  {d.error && d.status !== "succeeded" ? ` · ${d.error}` : ""}
                  {` · ${d.attempt} attempt${d.attempt === 1 ? "" : "s"}`}
                  {d.status === "pending" && d.attempt > 0 ? ` · next ${when(d.next_attempt_at)}` : ""}
                </p>
                <p className="font-mono text-[11px] text-cybermuted break-all">hc-delivery-id {d.id}</p>
              </div>
              {(d.status === "dead" || d.status === "succeeded") && (
                <button
                  onClick={() => redeliver(d.id)}
                  disabled={busy === d.id}
                  className="rounded-md border border-cyberborder px-2 py-1 text-xs text-cybertext/80 hover:border-neon hover:text-neon disabled:opacity-40 transition-colors"
                >
                  {busy === d.id ? "Queuing…" : "Redeliver"}
                </button>
              )}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
