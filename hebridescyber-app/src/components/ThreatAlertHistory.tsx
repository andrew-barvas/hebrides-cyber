"use client";

// What Threat Watch has told this account and what it couldn't deliver
// (/api/threats/alert-history), under the alert settings. Loaded when opened.
import Link from "next/link";
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { STATE_LABELS, STATE_PROBLEM, type AlertHistoryEntry } from "@/lib/threatWatch/alertHistoryText";
import { CHANNEL_LABELS, ROUTE_LABELS } from "@/lib/threatWatch/alertRouting";

type History = { days: number; entries: AlertHistoryEntry[] };
const when = (iso: string) => new Date(iso).toLocaleString("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });

export default function ThreatAlertHistory({ token }: { token: string }) {
  const [history, setHistory] = useState<History | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function load() {
    setLoading(true);
    setError(null);
    try {
      const res = await fetch("/api/threats/alert-history", { headers: { Authorization: `Bearer ${token}` } });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(body.error ?? "Could not load the alert history");
      setHistory(body as History);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="border-t border-cyberborder pt-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-sm font-medium text-cybertext">Alerts we&apos;ve sent you</h3>
        <Button size="sm" variant="secondary" disabled={loading} onClick={() => void load()}>
          {loading ? "Loading…" : history ? "Refresh" : "Show history"}
        </Button>
      </div>
      {error && (
        <p role="alert" className="mt-2 text-xs text-danger">
          {error}
        </p>
      )}
      {history && history.entries.length === 0 && <p className="mt-2 text-sm text-cybermuted">No alerts in the last {history.days} days.</p>}
      {history && history.entries.length > 0 && (
        <>
          <ul className="mt-2 divide-y divide-cyberborder text-sm">
            {history.entries.map((e, n) => (
              <li key={n} className="py-2">
                <span className="flex flex-wrap justify-between gap-x-3">
                  {e.threat ? (
                    <Link href={`/dashboard/threats/${e.threat.slug}`} className="min-w-0 text-neon hover:underline">
                      {e.threat.name}
                    </Link>
                  ) : (
                    <span className="text-cybermuted">A threat we&apos;ve since removed</span>
                  )}
                  <time dateTime={e.at} className="text-xs text-cybermuted">
                    {when(e.at)}
                  </time>
                </span>
                <span className="block text-xs text-cybermuted">
                  <span className={STATE_PROBLEM.has(e.state) ? "text-warning" : undefined}>{STATE_LABELS[e.state]}</span>
                  {e.channels.length > 0 && ` by ${e.channels.map((c) => CHANNEL_LABELS[c]).join(", ")}`}{e.route && ` · ${ROUTE_LABELS[e.route].label} · ${e.assets} asset${e.assets === 1 ? "" : "s"}`}
                </span>
              </li>
            ))}
          </ul>
          <p className="mt-2 text-xs text-cybermuted">The last {history.days} days, newest first. Webhook and SIEM deliveries are listed under Webhooks.</p>
        </>
      )}
    </div>
  );
}
