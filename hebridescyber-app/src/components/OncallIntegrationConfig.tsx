"use client";

// Paging PagerDuty or Opsgenie when a scan finds something critical. An account
// can have both, and each is paged (src/lib/oncallAlerts.ts).
import { useCallback, useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import { Input, Label } from "@/components/ui/input";
import { getSession } from "@/lib/auth";
import { supabase } from "@/lib/supabaseClient";

type Provider = "pagerduty" | "opsgenie";
// Never the keys: they aren't asked for once saved.
type Connection = { provider: Provider; region: "us" | "eu" | null; created_at: string; last_error: string | null; failing_since: string | null };

const PROVIDERS: Provider[] = ["pagerduty", "opsgenie"];
const NAMES: Record<Provider, string> = { pagerduty: "PagerDuty", opsgenie: "Opsgenie" };
const KEY_LABELS: Record<Provider, string> = { pagerduty: "PagerDuty integration key (Events API v2)", opsgenie: "Opsgenie API key" };
const when = (iso: string) => new Date(iso).toLocaleString("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });

export default function OncallIntegrationConfig() {
  const [connections, setConnections] = useState<Connection[] | null>(null);
  const [form, setForm] = useState<{ provider: Provider; key: string; region: "us" | "eu" } | null>(null);
  const [busy, setBusy] = useState<Provider | null>(null);
  const [removing, setRemoving] = useState<Provider | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);

  const load = useCallback(async () => {
    const { data, error: loadError } = await supabase.from("ticket_integrations").select("provider, region, created_at, last_error, failing_since").in("provider", PROVIDERS);
    // "Not connected" would send someone to set up paging they already have.
    if (loadError) setError("We couldn't load your on-call connections. Reload the page to try again.");
    else setConnections((data as Connection[] | null) ?? []);
  }, []);
  useEffect(() => {
    void load();
  }, [load]);

  async function run(provider: Provider, method: string, body: object, done: (answer: { closed?: boolean }) => string): Promise<boolean> {
    setError(null);
    setMessage(null);
    setBusy(provider);
    try {
      const session = await getSession();
      if (!session) throw new Error("Not signed in.");
      const res = await fetch("/api/account/oncall-integration", { method, headers: { Authorization: `Bearer ${session.access_token}`, "Content-Type": "application/json" }, body: JSON.stringify({ provider, ...body }) });
      const answer = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(answer.error ?? "That didn't work. Try again.");
      await load();
      setMessage(done(answer));
      return true;
    } catch (err) {
      // A failed test changes what we know about the connection too.
      await load();
      setError((err as Error).message);
      return false;
    } finally {
      setBusy(null);
    }
  }

  async function save(e: React.FormEvent) {
    e.preventDefault();
    if (!form) return;
    const { provider, region } = form;
    const key = form.key.trim();
    const ok = await run(provider, "POST", provider === "pagerduty" ? { routingKey: key } : { apiKey: key, region }, () => `${NAMES[provider]} is connected. New critical findings will page your on-call team.`);
    if (ok) setForm(null);
  }

  const keyForm = form && (
    <form onSubmit={save} className="space-y-3 rounded-lg border border-cyberborder p-4">
      <div className="space-y-1">
        <Label htmlFor="oncall-key">{KEY_LABELS[form.provider]}</Label>
        <Input id="oncall-key" type="password" autoComplete="off" required value={form.key} onChange={(e) => setForm({ ...form, key: e.target.value })} />
      </div>
      {form.provider === "opsgenie" && (
        <div className="space-y-1">
          <Label htmlFor="oncall-region">Region</Label>
          <select id="oncall-region" value={form.region} onChange={(e) => setForm({ ...form, region: e.target.value as "us" | "eu" })} className="h-10 w-full rounded-md border border-cyberborder bg-cyberbg px-3 text-sm text-cybertext">
            <option value="us">US</option>
            <option value="eu">EU</option>
          </select>
        </div>
      )}
      <div className="flex flex-wrap gap-2">
        <Button type="submit" size="sm" disabled={busy !== null}>{busy === form.provider ? "Checking…" : "Check and save"}</Button>
        <Button type="button" size="sm" variant="ghost" onClick={() => setForm(null)}>Cancel</Button>
      </div>
    </form>
  );
  const connected = (p: Provider) => connections?.some((c) => c.provider === p);

  return (
    <details className="rounded-lg border border-cyberborder bg-cyberpanel" open={connections?.some((c) => c.failing_since) || undefined}>
      <summary className="cursor-pointer px-5 py-4 text-sm font-semibold text-cybertext">
        On-call alerting <span className="font-normal text-cybermuted">(page PagerDuty or Opsgenie about new critical findings)</span>
      </summary>
      <div className="space-y-4 px-5 pb-5 pt-1">
        <p className="text-sm text-cybermuted">
          A new critical finding pages your on-call team. The page closes by itself once a later scan confirms the problem is fixed. If a page isn&apos;t accepted, we keep trying for up to 7 days and email the account owner.
        </p>
        {error && <p role="alert" className="text-sm text-danger">{error}</p>}
        {message && <p role="status" className="text-sm text-neon">{message}</p>}
        {!connections && !error && <p className="text-sm text-cybermuted">Loading…</p>}

        {!!connections?.length && (
          <ul className="space-y-3">
            {connections.map((c) => (
              <li key={c.provider} className="space-y-3 rounded-lg border border-cyberborder p-4">
                <div>
                  <p className="font-medium text-cybertext">{NAMES[c.provider]}{c.provider === "opsgenie" && c.region && ` (${c.region.toUpperCase()} region)`}</p>
                  {c.last_error ? (
                    <p className="mt-1 text-xs text-danger [overflow-wrap:anywhere]">
                      Last problem: {c.last_error}.{c.failing_since && ` Failing since ${when(c.failing_since)}. Any page that is waiting is tried again every 10 minutes or so.`}
                    </p>
                  ) : (
                    <p className="mt-1 text-xs text-cybermuted">Connected.</p>
                  )}
                </div>
                {form?.provider === c.provider ? keyForm : (
                  <div className="flex flex-wrap gap-2">
                    <Button size="sm" variant="secondary" disabled={busy !== null} onClick={() => void run(c.provider, "PATCH", { test: true }, (a) => `${NAMES[c.provider]} accepted a test page${a.closed === false ? ", but not its closing. Close it there yourself." : " and closed it again. It may have alerted whoever is on call."}`)}>
                      {busy === c.provider ? "Working…" : "Send a test"}
                    </Button>
                    <Button size="sm" variant="secondary" disabled={busy !== null} onClick={() => setForm({ provider: c.provider, key: "", region: c.region ?? "us" })}>Change key</Button>
                    {removing === c.provider ? (
                      <>
                        <Button size="sm" variant="secondary" disabled={busy !== null} onClick={() => void run(c.provider, "DELETE", {}, () => `${NAMES[c.provider]} is disconnected.`).then(() => setRemoving(null))}>Yes, disconnect</Button>
                        <Button size="sm" variant="ghost" onClick={() => setRemoving(null)}>Keep</Button>
                      </>
                    ) : (
                      <Button size="sm" variant="ghost" onClick={() => setRemoving(c.provider)}>Disconnect</Button>
                    )}
                  </div>
                )}
              </li>
            ))}
          </ul>
        )}

        {connections && (form && !connected(form.provider) ? keyForm : (
          <div className="flex flex-wrap gap-2">
            {PROVIDERS.filter((p) => !connected(p)).map((p) => (
              <Button key={p} size="sm" variant="secondary" disabled={busy !== null} onClick={() => setForm({ provider: p, key: "", region: "us" })}>Connect {NAMES[p]}</Button>
            ))}
          </div>
        ))}
      </div>
    </details>
  );
}
