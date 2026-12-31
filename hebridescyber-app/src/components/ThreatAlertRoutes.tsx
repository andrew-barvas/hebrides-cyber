"use client";

// Threat Watch alert routing (docs/THREAT-WATCH.md §8.2, §8.4): which channels
// each kind of alert goes to, extra team recipients, escalation timings, and
// the account's Threat Watch audit export (§9). Hidden while Threat Watch is
// switched off (the API answers 404).
import { useCallback, useEffect, useState } from "react";
import ThreatAlertHistory from "@/components/ThreatAlertHistory";
import { Button } from "@/components/ui/button";
import { ALERT_CHANNELS, ALERT_ROUTES, CHANNEL_LABELS, ROUTE_LABELS, type AlertChannel, type AlertRoute, type PlanChannels, type RoutingTable } from "@/lib/threatWatch/alertRouting";

type Settings = {
  routing: RoutingTable;
  defaults: RoutingTable;
  extra_recipients: string[];
  escalate_first_hours: number;
  escalate_second_hours: number;
  change_alerts: boolean;
  email_responsible: boolean;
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
  const [changeAlerts, setChangeAlerts] = useState(true);
  const [responsible, setResponsible] = useState(false);
  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const apply = (s: Settings) => {
    setSettings(s);
    setDraft(s.routing);
    setExtra(s.extra_recipients);
    setFirst(s.escalate_first_hours);
    setSecond(s.escalate_second_hours);
    setChangeAlerts(s.change_alerts);
    setResponsible(s.email_responsible);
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
        body: JSON.stringify({ channels: draft, extra_recipients: extra, escalate_first_hours: first, escalate_second_hours: second, change_alerts: changeAlerts, email_responsible: responsible }),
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
          <div>
            <table className="block w-full text-xs max-sm:text-sm sm:table">
              <thead className="hidden sm:table-header-group">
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
              <tbody className="block sm:table-row-group">
                {ALERT_ROUTES.map((r) => (
                  <tr key={r} className="block border-t border-cyberborder py-2 sm:table-row sm:py-0">
                    <td className="block py-2 text-cybertext sm:table-cell sm:max-w-52 sm:pr-3">
                      <span className="font-medium">{ROUTE_LABELS[r].label}</span>
                      <span className="block text-xs text-cybermuted">{ROUTE_LABELS[r].help}</span>
                    </td>
                    {ALERT_CHANNELS.map((c) => (
                      <td key={c} className="block sm:table-cell sm:py-2 sm:pr-3">
                        {/* On a phone the label carries the channel's name, so the whole line is the target. */}
                        <label
                          data-label={`${CHANNEL_LABELS[c]}${planAllows(settings.plan, c) ? "" : ` (${PLAN_NOTE[c]})`}`}
                          className="flex min-h-11 cursor-pointer items-center justify-between gap-3 text-cybertext before:content-[attr(data-label)] sm:inline-flex sm:min-h-6 sm:min-w-6 sm:before:hidden"
                        >
                        <input
                          type="checkbox"
                          className="size-5 accent-neon sm:size-4"
                          aria-label={`${ROUTE_LABELS[r].label}: ${CHANNEL_LABELS[c]}`}
                          checked={draft[r][c]}
                          disabled={!planAllows(settings.plan, c)}
                          onChange={(e) => toggle(r, c, e.target.checked)}
                        />
                        </label>
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <label className="flex min-h-11 items-start gap-2 text-xs text-cybertext max-md:text-sm">
            <input type="checkbox" className="mt-0.5 size-5 shrink-0 accent-neon sm:size-4" checked={changeAlerts} onChange={(e) => setChangeAlerts(e.target.checked)} />
            <span>
              Tell me when something changes about a threat I&apos;m already exposed to
              <span className="block text-cybermuted">When attacks on it become much more likely, code to exploit it goes public, it&apos;s used in real attacks or by ransomware groups, or a vendor changes its fix advice. Sent by email, Slack or Teams, as set above.</span>
            </span>
          </label>

          {settings.team.length > 0 && settings.plan.chat && (
            <fieldset className="space-y-1">
              <legend className="text-xs text-cybermuted">Also email these team members</legend>
              <div className="flex flex-wrap gap-3">
                {settings.team.map((m) => (
                  <label key={m.user_id} className="flex min-w-0 items-center gap-2 text-xs text-cybertext/70 max-md:min-h-11 max-md:text-sm">
                    <input
                      type="checkbox"
                      className="size-5 shrink-0 accent-neon sm:size-4"
                      checked={extra.includes(m.user_id)}
                      onChange={(e) => setExtra((cur) => (e.target.checked ? [...cur, m.user_id] : cur.filter((x) => x !== m.user_id)))}
                    />
                    <span className="min-w-0 wrap-anywhere">
                      {m.email ?? m.user_id} ({m.role})
                    </span>
                  </label>
                ))}
              </div>
            </fieldset>
          )}

          {settings.team.length > 0 && settings.plan.chat && (
            <label className="flex min-h-11 items-start gap-2 text-xs text-cybertext max-md:text-sm">
              <input type="checkbox" className="mt-0.5 size-5 shrink-0 accent-neon sm:size-4" checked={responsible} onChange={(e) => setResponsible(e.target.checked)} />
              <span>
                Also email the person responsible for the asset
                <span className="block text-cybermuted">The team member set as its owner in the asset register. They hear about their own assets only, for alerts with Email ticked above. Devices aren&apos;t included, because only you can see those.</span>
              </span>
            </label>
          )}

          {settings.plan.escalation && (
            <div className="flex flex-wrap items-end gap-4 text-xs text-cybertext/70">
              <label className="flex flex-col gap-1">
                Escalate if still open and unassigned after (hours)
                <input type="number" min={1} max={720} value={first} onChange={(e) => setFirst(Number(e.target.value))} className="w-24 rounded-md border border-cyberborder bg-cyberbg px-2 py-1 text-cybertext max-md:h-11" />
              </label>
              <label className="flex flex-col gap-1">
                Escalate again if still open after (hours)
                <input type="number" min={2} max={2160} value={second} onChange={(e) => setSecond(Number(e.target.value))} className="w-24 rounded-md border border-cyberborder bg-cyberbg px-2 py-1 text-cybertext max-md:h-11" />
              </label>
              <p className="w-full text-cybermuted">Escalations go to the owner, team admins and your on-call integration, for urgent exposures only.</p>
            </div>
          )}

          <div className="flex flex-wrap items-center gap-3">
            <Button size="sm" onClick={save} disabled={saving}>
              {saving ? "Saving…" : "Save alert routes"}
            </Button>
            {message && <span className="text-xs text-cybermuted">{message}</span>}
            <span className="flex flex-wrap items-center gap-x-4 text-xs text-cybermuted sm:ml-auto sm:gap-x-2">
              <span className="max-sm:w-full">Threat Watch audit log, last 30 days:</span>
              <button onClick={() => exportAudit("csv")} className="text-neon hover:underline max-md:min-w-11">CSV</button>
              <button onClick={() => exportAudit("json")} className="text-neon hover:underline max-md:min-w-11">JSON</button>
            </span>
          </div>

          <ThreatAlertHistory token={token} />
        </div>
      )}
    </section>
  );
}
