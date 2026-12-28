// What Threat Watch has told an account, for the Integrations page: alerts sent,
// reminders, alerts we couldn't deliver, and any still waiting. Sent and failed
// ones come from the audit log, because the alert ledger (threat_alerts) drops an
// exposure's rows once it is dealt with. The raw error is never returned: it can
// hold a webhook address.
import type { SupabaseClient } from "@supabase/supabase-js";
import { NO_CHANNEL, TOO_LATE, type AlertHistoryEntry, type AlertHistoryState } from "./alertHistoryText";
import { ALERT_CHANNELS, ALERT_ROUTES, type AlertChannel, type AlertRoute } from "./alertRouting";

export const ALERT_HISTORY_DAYS = 90;
/** Newest log entries read. A failed alert logs one per asset, so this is more than is shown. */
const LOG_LIMIT = 500;
const LEDGER_LIMIT = 500;
export const ALERT_HISTORY_MAX = 100;
const DAY_MS = 86_400_000;

type LogRow = { action: string; created_at: string; metadata: Record<string, unknown> | null };
type LedgerRow = { threat_id: string; route: string; attempts: number; created_at: string; notified_at: string | null; gave_up_at: string | null };

const STATE_OF: Record<string, AlertHistoryState> = { "threat_alert.sent": "sent", "threat_alert.failed": "failed", "threat_alert.escalated": "reminder", "threat_change_alert.sent": "update_sent", "threat_change_alert.failed": "update_failed" };
const channelsIn = (v: unknown): AlertChannel[] => ALERT_CHANNELS.filter((c) => Array.isArray(v) && v.includes(c));
// Only an urgent exposure is escalated, and that log entry doesn't repeat the route.
const routeIn = (v: unknown): AlertRoute => ((ALERT_ROUTES as readonly unknown[]).includes(v) ? (v as AlertRoute) : "urgent");

export async function loadAlertHistory(supabase: SupabaseClient, ownerId: string, now: Date): Promise<{ ok: true; entries: AlertHistoryEntry[] } | { ok: false; error: string }> {
  const since = new Date(now.getTime() - ALERT_HISTORY_DAYS * DAY_MS).toISOString();
  const ledger = () => supabase.from("threat_alerts").select("threat_id, route, attempts, created_at, notified_at, gave_up_at").eq("owner", ownerId).gte("created_at", since);
  const [logs, unsent, silent, late] = await Promise.all([
    supabase.from("audit_logs").select("action, created_at, metadata").eq("owner", ownerId).in("action", Object.keys(STATE_OF)).gte("created_at", since).order("created_at", { ascending: false }).limit(LOG_LIMIT),
    ledger().is("notified_at", null).is("gave_up_at", null).order("created_at", { ascending: false }).limit(LEDGER_LIMIT),
    ledger().eq("last_error", NO_CHANNEL).order("created_at", { ascending: false }).limit(LEDGER_LIMIT),
    // These aren't in the audit log.
    ledger().eq("last_error", TOO_LATE).order("created_at", { ascending: false }).limit(LEDGER_LIMIT),
  ]);
  const failed = logs.error ?? unsent.error ?? silent.error ?? late.error;
  if (failed) return { ok: false, error: failed.message };
  const logRows = (logs.data ?? []) as LogRow[];
  const unsentRows = (unsent.data ?? []) as LedgerRow[];
  const silentRows = (silent.data ?? []) as LedgerRow[];
  const lateRows = (late.data ?? []) as LedgerRow[];

  const ids = [...new Set([...unsentRows, ...silentRows, ...lateRows].map((r) => r.threat_id))];
  const slugs = [...new Set(logRows.map((r) => String(r.metadata?.threat ?? "")).filter(Boolean))];
  const none = Promise.resolve({ data: [], error: null });
  const [byId, bySlug] = await Promise.all([
    ids.length ? supabase.from("threats").select("id, slug, name").in("id", ids) : none,
    slugs.length ? supabase.from("threats").select("id, slug, name").in("slug", slugs) : none,
  ]);
  const unnamed = byId.error ?? bySlug.error;
  if (unnamed) return { ok: false, error: unnamed.message };
  const names = new Map<string, { slug: string; name: string }>();
  for (const t of [...(byId.data ?? []), ...(bySlug.data ?? [])] as Array<{ id: string; slug: string; name: string }>) {
    names.set(t.id, { slug: t.slug, name: t.name });
    names.set(t.slug, { slug: t.slug, name: t.name });
  }

  // One line per message: rows about the same threat, written in the same minute.
  const lines = new Map<string, AlertHistoryEntry>();
  const add = (threat: string, e: Omit<AlertHistoryEntry, "threat">) => {
    const key = [threat, e.state, e.route, e.at.slice(0, 16), e.channels.join()].join(" ");
    const line = lines.get(key);
    if (line) line.assets += e.assets;
    else lines.set(key, { ...e, threat: names.get(threat) ?? null });
  };
  for (const r of logRows) {
    const m = r.metadata ?? {};
    const state = STATE_OF[r.action];
    if (state === "update_sent" || state === "update_failed") {
      // A failed one is tried again, and its entry lists the channels wanted, not those that worked.
      add(String(m.threat ?? ""), { at: r.created_at, state, route: null, channels: state === "update_sent" ? channelsIn(m.channels) : [], assets: 0 });
      continue;
    }
    add(String(m.threat ?? ""), {
      at: r.created_at,
      state,
      route: routeIn(m.route),
      channels: channelsIn(m.channels ?? m.channels_sent),
      assets: Array.isArray(m.exposure_ids) ? m.exposure_ids.length : 1,
    });
  }
  for (const r of silentRows) add(r.threat_id, { at: r.notified_at ?? r.created_at, state: "no_channel", route: routeIn(r.route), channels: [], assets: 1 });
  for (const r of lateRows) add(r.threat_id, { at: r.gave_up_at ?? r.created_at, state: "failed", route: routeIn(r.route), channels: [], assets: 1 });
  const past = [...lines.values()].sort((a, b) => Date.parse(b.at) - Date.parse(a.at));
  lines.clear();
  for (const r of unsentRows) add(r.threat_id, { at: r.created_at, state: r.attempts > 0 ? "retrying" : "waiting", route: routeIn(r.route), channels: [], assets: 1 });
  return { ok: true, entries: [...lines.values(), ...past].slice(0, ALERT_HISTORY_MAX) };
}
