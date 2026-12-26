// What we've told an account about its own sites (new hostnames, DNS,
// certificates, services, lookalike domains) and whether it got through. Read
// from the audit log, where deliverNotice (attackSurfaceMonitor.ts) records
// every attempt, so the history starts when that did. An error's words are
// never stored: they can hold a webhook address.
import type { SupabaseClient } from "@supabase/supabase-js";
import { ALERT_KINDS, type AlertKind } from "./alertKinds";
import { logAuditEvent } from "./audit";
import { SITE_ALERT_CHANNELS, type SiteAlertChannel, type SiteAlertEntry } from "./siteAlertHistoryText";

export const SITE_ALERT_HISTORY_DAYS = 90;
const LOG_LIMIT = 500;
const MAX_SHOWN = 100;
const DAY_MS = 86_400_000;
const SENT = "site_alert.sent";
const FAILED = "site_alert.failed";

export async function recordSiteAlert(supabase: SupabaseClient, ownerId: string, alert: { kind: AlertKind; title: string; channels: SiteAlertChannel[]; failed: SiteAlertChannel[]; retried?: false }): Promise<void> {
  await logAuditEvent(supabase, { ownerId, action: alert.channels.length > 0 ? SENT : FAILED, resourceType: "site_alert", metadata: alert });
}

const channelsIn = (v: unknown) => SITE_ALERT_CHANNELS.filter((c) => Array.isArray(v) && v.includes(c));

export async function loadSiteAlertHistory(supabase: SupabaseClient, ownerId: string, now: Date): Promise<{ ok: true; entries: SiteAlertEntry[] } | { ok: false; error: string }> {
  const since = new Date(now.getTime() - SITE_ALERT_HISTORY_DAYS * DAY_MS).toISOString();
  const { data, error } = await supabase
    .from("audit_logs")
    .select("action, created_at, metadata")
    .eq("owner", ownerId)
    .in("action", [SENT, FAILED])
    .gte("created_at", since)
    .order("created_at", { ascending: false })
    .limit(LOG_LIMIT);
  if (error) return { ok: false, error: error.message };
  const entries: SiteAlertEntry[] = [];
  // Most undelivered alerts are tried again after the next scan: one line, not one
  // per try, until one gets through.
  const failing = new Set<string>();
  for (const r of (data ?? []) as Array<{ action: string; created_at: string; metadata: Record<string, unknown> | null }>) {
    const m = r.metadata ?? {};
    const title = typeof m.title === "string" && m.title ? m.title : "An alert about your sites";
    const sent = r.action === SENT;
    if (sent) failing.delete(title);
    else if (m.retried !== false) {
      if (failing.has(title)) continue;
      failing.add(title);
    }
    entries.push({ at: r.created_at, kind: ALERT_KINDS.find((k) => k === m.kind) ?? null, title, sent, channels: channelsIn(m.channels), failed: channelsIn(m.failed) });
  }
  return { ok: true, entries: entries.slice(0, MAX_SHOWN) };
}
