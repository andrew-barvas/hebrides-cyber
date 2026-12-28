// What an account uses in a month (CO-01, migration 163): scans, scan time, API
// calls and AI calls, with its sites and devices now. Nothing is
// charged by them. ai/allowance.ts reads the AI calls for its monthly ceiling.
import type { SupabaseClient } from "@supabase/supabase-js";

export type UsageKind = "api_call" | "ai_call";

export type MonthUsage = {
  /** The month, as YYYY-MM. Months are UTC. */
  month: string;
  scans: number;
  scanSeconds: number;
  /** Null when we weren't counting calls yet. */
  apiCalls: number | null;
  aiCalls: number | null;
};

export type AccountUsage = {
  sites: { count: number; allowed: number };
  devices: number;
  /** This month, then last month. */
  months: MonthUsage[];
  /** When we began counting calls, if that was during or after last month. */
  callsCountedFrom: string | null;
};

/** Adds one to this month's count. Best-effort: never throws, and never fails what it counts. */
export async function recordUsage(sb: SupabaseClient, owner: string, kind: UsageKind): Promise<void> {
  try {
    const { error } = await sb.rpc("count_usage", { p_owner: owner, p_kind: kind });
    if (error) console.error(`[usage] could not count one ${kind}: ${error.message}`);
  } catch (err) {
    console.error(`[usage] could not count one ${kind}: ${(err as Error).message}`);
  }
}

/** This month and the one before, as the first day of each. */
export function usageMonths(now: Date): string[] {
  return [0, 1].map((back) => new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - back, 1)).toISOString().slice(0, 10));
}

type Row = { scans: number; scan_seconds: number; api_calls: number | null; ai_calls: number | null; counted_from: string | null };

/** Throws when any figure can't be read, so a failure is never shown as a zero. */
export async function loadAccountUsage(sb: SupabaseClient, owner: string, now = new Date()): Promise<AccountUsage> {
  const months = usageMonths(now);
  const [sites, allowed, devices, ...used] = await Promise.all([
    // A paused site isn't scanned and doesn't use the plan's allowance.
    sb.from("monitored_targets").select("id", { count: "exact", head: true }).eq("owner", owner).is("paused_at", null),
    sb.rpc("monitored_targets_cap", { p_owner: owner }),
    sb.from("agent_devices").select("id", { count: "exact", head: true }).eq("owner", owner).is("revoked_at", null),
    ...months.map((m) => sb.rpc("account_usage", { p_owner: owner, p_month: m })),
  ]);
  for (const r of [sites, allowed, devices, ...used]) if (r.error) throw new Error(`Could not read usage: ${r.error.message}`);
  const rows = used.map((r) => (r.data as Row[] | null)?.[0]);
  if (sites.count === null || devices.count === null || typeof allowed.data !== "number" || rows.some((r) => !r)) throw new Error("Could not read usage: no answer");
  const from = rows[0]!.counted_from;
  return {
    sites: { count: sites.count, allowed: allowed.data },
    devices: devices.count,
    months: rows.map((r, i) => ({ month: months[i].slice(0, 7), scans: r!.scans, scanSeconds: r!.scan_seconds, apiCalls: r!.api_calls, aiCalls: r!.ai_calls })),
    callsCountedFrom: from && Date.parse(from) >= Date.parse(months[1]) ? from : null,
  };
}

export function scanTime(seconds: number): string {
  if (seconds === 0) return "0 min";
  if (seconds < 60) return "Under 1 min";
  const minutes = Math.round(seconds / 60);
  return minutes < 60 ? `${minutes} min` : `${Math.floor(minutes / 60)} h ${minutes % 60} min`;
}

export function monthName(month: string): string {
  return new Date(`${month}-01T00:00:00Z`).toLocaleDateString("en-GB", { month: "long", year: "numeric", timeZone: "UTC" });
}
