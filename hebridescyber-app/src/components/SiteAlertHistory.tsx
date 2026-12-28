"use client";

// The alerts we've sent about this account's sites, and any that didn't get
// through (/api/account/site-alert-history), under their switches. Loaded when opened.
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { deliveryText, type SiteAlertEntry } from "@/lib/siteAlertHistoryText";
import { supabase } from "@/lib/supabaseClient";
import { cn } from "@/lib/utils";

type History = { days: number; entries: SiteAlertEntry[] };
const when = (iso: string) => new Date(iso).toLocaleString("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });

export default function SiteAlertHistory() {
  const [history, setHistory] = useState<History | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  async function load() {
    setLoading(true);
    setError(null);
    try {
      const { data } = await supabase.auth.getSession();
      if (!data.session) throw new Error("Sign in again to see the alert history");
      const res = await fetch("/api/account/site-alert-history", { headers: { Authorization: `Bearer ${data.session.access_token}` } });
      const body = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(body.error ?? "Could not load the alert history");
      setHistory(body as History);
    } catch (err) {
      setHistory(null);
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="border-t border-cyberborder pt-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-sm font-medium text-cybertext">Alerts we&apos;ve sent about your sites</h3>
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
        <ul className="mt-2 divide-y divide-cyberborder text-sm">
          {history.entries.map((e, n) => (
            <li key={n} className="py-2">
              <span className="flex flex-wrap justify-between gap-x-3">
                <span className="min-w-0 break-words text-cybertext">{e.title}</span>
                <time dateTime={e.at} className="text-xs text-cybermuted">
                  {when(e.at)}
                </time>
              </span>
              <span className={cn("block text-xs text-cybermuted", e.failed.length > 0 && "text-warning")}>{deliveryText(e)}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
