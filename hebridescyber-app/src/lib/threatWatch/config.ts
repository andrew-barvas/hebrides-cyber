// Threat Watch switches and plan tier (docs/THREAT-WATCH.md §10.4, §14).
//
// THREAT_WATCH_ENABLED=true turns the customer board, its API routes and the
// catalogue job on. Off by default, so each phase merges dark. The admin
// Threats tab works either way, so curators can prepare the catalogue (and
// switch the board off) before customers see anything.
//
// The kill switches reuse tool_kill_switches (migration 055): a row named
// below with disabled=true stops that part without a deploy. An absent row
// means "on", as for the scan tools.
import type { SupabaseClient } from "@supabase/supabase-js";
import type { PlanTier } from "../planAccess";

/** The threat board is on every paid plan (§14, OT-74 decided 2026-12-12). */
export const THREAT_BOARD_TIER: PlanTier = "basic";

/** "Am I affected?" per host, with evidence, the fix tracker, timeline and "Check it's fixed" are Pro and up (§14). */
export const THREAT_EXPOSURES_TIER: PlanTier = "pro";

/** Every client's threats on one page, and its CSV: Agency and Lookout Assured (§14), on the plan of the person looking. */
export const THREAT_PORTFOLIO_TIER: PlanTier = "agency";

export function threatWatchEnabled(env: Record<string, string | undefined> = process.env): boolean {
  return env.THREAT_WATCH_ENABLED === "true";
}

export const THREAT_SWITCHES = ["threat_watch.board", "threat_watch.kev_seed", "threat_watch.alerts", "threat_watch.webhooks", "threat_watch.advisory_seed", "threat_watch.safe_checks", "threat_watch.public_pages", "threat_watch.auto_list"] as const;
export type ThreatSwitch = (typeof THREAT_SWITCHES)[number];

export const THREAT_SWITCH_LABELS: Record<ThreatSwitch, { label: string; help: string }> = {
  "threat_watch.board": {
    label: "Customer threat board",
    help: "Off: /dashboard/threats says the board is paused, and its API answers 503.",
  },
  "threat_watch.kev_seed": {
    label: "KEV auto-drafts and intel refresh",
    help: "Off: the 6-hourly run stops drafting threats from new KEV entries and stops refreshing KEV, EPSS and exploit-code intel.",
  },
  "threat_watch.alerts": {
    label: "Customer alerts",
    help: "Off: no Threat Watch emails, Slack or Teams messages, escalations, or webhook and SIEM events are created. They catch up when it's back on.",
  },
  "threat_watch.webhooks": {
    label: "Webhook deliveries",
    help: "Off: queued webhooks (Threat Watch, failed scans and new findings) stay in the queue and aren't sent until it's back on.",
  },
  "threat_watch.advisory_seed": {
    label: "Vendor-advisory auto-drafts",
    help: "Off: the run stops drafting threats from Microsoft, Oracle, NVD and NCSC advisories before KEV lists them.",
  },
  "threat_watch.safe_checks": {
    label: "Check it's fixed",
    help: "Off: customers can't ask for a recheck, and rechecks already queued end as Couldn't check. Regular scans aren't affected.",
  },
  "threat_watch.public_pages": {
    label: "Public advisory pages",
    help: "Off: /threats and every advisory page return 404, and advisories leave the RSS feed, sitemap and daily brief.",
  },
  "threat_watch.auto_list": {
    label: "Automatic vulnerability list",
    help: "Off: automatic entries (CISA, Microsoft, Oracle, NVD, NCSC) leave /threats, the RSS feed and the sitemap, and their CVE pages return 404. Our own advisories stay up.",
  },
};

export function isThreatSwitch(value: unknown): value is ThreatSwitch {
  return typeof value === "string" && (THREAT_SWITCHES as readonly string[]).includes(value);
}

/** The switches an admin has turned off. Unknown names and disabled=false rows are ignored. */
export function parseThreatSwitches(rows: Array<{ tool_name: string; disabled: boolean }> | null | undefined): Set<ThreatSwitch> {
  const off = new Set<ThreatSwitch>();
  for (const row of rows ?? []) if (row.disabled && isThreatSwitch(row.tool_name)) off.add(row.tool_name);
  return off;
}

/** The switches that are off, or null when the table couldn't be read (the caller decides what that means). */
export async function readThreatSwitches(supabase: SupabaseClient): Promise<Set<ThreatSwitch> | null> {
  const { data, error } = await supabase.from("tool_kill_switches").select("tool_name, disabled").in("tool_name", [...THREAT_SWITCHES]);
  if (error) return null;
  return parseThreatSwitches(data as Array<{ tool_name: string; disabled: boolean }>);
}
