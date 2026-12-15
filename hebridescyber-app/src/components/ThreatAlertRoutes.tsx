"use client";

// Threat Watch alert routing (docs/THREAT-WATCH.md §8.2, §8.4): which channels
// each kind of alert goes to, extra team recipients, escalation timings, and
// the account's Threat Watch audit export (§9). Hidden while Threat Watch is
// switched off (the API answers 404).
import { useCallback, useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import { ALERT_CHANNELS, ALERT_ROUTES, CHANNEL_LABELS, ROUTE_LABELS, type AlertChannel, type AlertRoute, type PlanChannels, type RoutingTable } from "@/lib/threatWatch/alertRouting";

type Settings = {
  routing: RoutingTable;
  defaults: RoutingTable;
  extra_recipients: string[];
  escalate_first_hours: number;
  escalate_second_hours: number;
  team: Array<{ user_id: string; email: string | null; role: string }>;
  plan: PlanChannels;
};

function planAllows(plan: PlanChannels, channel: AlertChannel): boolean {
  if (channel === "email") return plan.email;
  if (channel === "slack" || channel === "teams") return plan.chat;
  if (channel === "webhooks") return plan.webhooks;
  return plan.siem;
}

const PLAN_NOTE: Record<AlertChannel, string> = {
  email: "",
  slack: "Pro and up",
  teams: "Pro and up",
  webhooks: "Pro and up",
  siem: "Agency and up",
};

export default function ThreatAlertRoutes({ token }: { token: string }) {
  const [settings, setSettings] = useState<Settings | null>(null);
  const [hidden, setHidden] = useState(false);
  const [draft, setDraft] = useState<RoutingTable | null>(null);
  const [extra, setExtra] = useState<string[]>([]);
  const [first, setFirst] = useState(24);
  const [second, setSecond] = useState(168);
  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const apply = (s: Settings) => {
    setSettings(s);
    setDraft(s.routing);
    setExtra(s.extra_recipients);
    setFirst(s.escalate_first_hours);
    setSecond(s.escalate_second_hours);
  };

  const load = useCallback(async () => {
    try {
      const res = await fetch("/api/threats/alert-routes", { headers: { Authorization: `Bearer ${token}` } });
      if (res.status === 404 || res.status === 403) {
        setHidden(true);
        return;
      }
      const body = await res.json();
      if (!res.ok) throw new Error(body.error ?? "Could not load alert routes");
      apply(body as Settings);
    } catch (err) {
      setError((err as Error).message);
    }
  }, [token]);

  useEffect(() => {
    load();
  }, [load]);

  async function save() {
    if (!draft) return;
    setSaving(true);
    setError(null);
    setMessage(null);
    try {
      const res = await fetch("/api/threats/alert-routes", {
        method: "PUT",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ channels: draft, extra_recipients: extra, escalate_first_hours: first, escalate_second_hours: second }),
      });
      const body = await res.json();
      if (!res.ok) throw new Error(body.error ?? "Could not save alert routes");
      apply(body as Settings);
      setMessage("Saved.");
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setSaving(false);
    }
  }

  async function exportAudit(format: "csv" | "json") {
    setError(null);
    try {
      const res = await fetch(`/api/account/audit-export?prefix=threat&format=${format}`, { headers: { Authorization: `Bearer ${token}` } });
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        throw new Error((body as { error?: string }).error ?? "Could not export the audit log");
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `threat-watch-audit.${format}`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError((err as Error).message);
    }
  }

  if (hidden) return null;

  const toggle = (route: AlertRoute, channel: AlertChannel, on: boolean) =>
    setDraft((d) => (d ? { ...d, [route]: { ...d[route], [channel]: on } } : d));

  return (
    <section className="rounded-xl border border-cyberborder bg-cyberpanel p-5">
      <h2 className="mb-4 font-mono text-xs text-cybermuted uppercase tracking-wide">// threat watch alerts</h2>
      <p className="mb-4 text-xs text-cybertext/50 leading-relaxed">
        Where we tell you when one of your assets is exposed to an actively exploited threat. Each asset alerts once per level,
        and again if Possibly exposed becomes Exposed. Slack and Teams use the channels set up above.
      </p>
      {error && <p className="mb-3 text-xs text-danger" role="alert">{error}</p>}
      {!settings || !draft ? (
        <p className="font-mono text-xs text-cybermuted">// loading…</p>
      ) : (
        <div className="space-y-4">
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead>
                <tr className="text-left text-cybermuted">
                  <th className="py-1 pr-3 font-normal">Alert</th>
                  {ALERT_CHANNELS.map((c) => (
                    <th key={c} className="py-1 pr-3 font-normal">
                      {CHANNEL_LABELS[c]}
                      {!planAllows(settings.plan, c) && <span className="block text-[11px] text-cybermuted/80">{PLAN_NOTE[c]}</span>}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {ALERT_ROUTES.map((r) => (
                  <tr key={r} className="border-t border-cyberborder">
                    <td className="py-2 pr-3 text-cybertext/80" title={ROUTE_LABELS[r].help}>{ROUTE_LABELS[r].label}</td>
                    {ALERT_CHANNELS.map((c) => (
                      <td key={c} className="py-2 pr-3">
                        <input
                          type="checkbox"
                          aria-label={`${ROUTE_LABELS[r].label}: ${CHANNEL_LABELS[c]}`}
                          checked={draft[r][c]}
                          disabled={!planAllows(settings.plan, c)}
                          onChange={(e) => toggle(r, c, e.target.checked)}
                        />
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {settings.team.length > 0 && settings.plan.chat && (
            <fieldset className="space-y-1">
              <legend className="text-xs text-cybermuted">Also email these team members</legend>
              <div className="flex flex-wrap gap-3">
                {settings.team.map((m) => (
                  <label key={m.user_id} className="flex items-center gap-1 text-xs text-cybertext/70">
                    <input
                      type="checkbox"
                      checked={extra.includes(m.user_id)}
                      onChange={(e) => setExtra((cur) => (e.target.checked ? [...cur, m.user_id] : cur.filter((x) => x !== m.user_id)))}
                    />
                    {m.email ?? m.user_id} ({m.role})
                  </label>
                ))}
              </div>
            </fieldset>
          )}

          {settings.plan.escalation && (
            <div className="flex flex-wrap items-end gap-4 text-xs text-cybertext/70">
              <label className="flex flex-col gap-1">
                Escalate if still open and unassigned after (hours)
                <input type="number" min={1} max={720} value={first} onChange={(e) => setFirst(Number(e.target.value))} className="w-24 rounded-md border border-cyberborder bg-cyberbg px-2 py-1 text-cybertext" />
              </label>
              <label className="flex flex-col gap-1">
                Escalate again if still open after (hours)
                <input type="number" min={2} max={2160} value={second} onChange={(e) => setSecond(Number(e.target.value))} className="w-24 rounded-md border border-cyberborder bg-cyberbg px-2 py-1 text-cybertext" />
              </label>
              <p className="w-full text-cybermuted">Escalations go to the owner, team admins and your on-call integration, for urgent exposures only.</p>
            </div>
          )}

          <div className="flex flex-wrap items-center gap-3">
            <Button size="sm" onClick={save} disabled={saving}>
              {saving ? "Saving…" : "Save alert routes"}
            </Button>
            {message && <span className="text-xs text-cybermuted">{message}</span>}
            <span className="ml-auto flex items-center gap-2 text-xs text-cybermuted">
              Threat Watch audit log, last 30 days:
              <button onClick={() => exportAudit("csv")} className="hover:text-neon transition-colors">CSV</button>
              <button onClick={() => exportAudit("json")} className="hover:text-neon transition-colors">JSON</button>
            </span>
          </div>
        </div>
      )}
    </section>
  );
}
