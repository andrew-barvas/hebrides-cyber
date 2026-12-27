// The account's devices counted by status, day by day (migration 157,
// agent_device_history()). The counting is in the database, so 250 devices over
// 90 days is one small answer.
//
// greatest() ignores a null, so an account with no history yet would get days
// it has no answers for: readDeviceHistory() returns none until a device has
// reported.
import type { SupabaseClient } from "@supabase/supabase-js";

export const HISTORY_DAYS = [30, 90] as const;
export type HistoryDays = (typeof HISTORY_DAYS)[number];
/** Kept 13 months, as asset history is. */
export const DEVICE_HISTORY_RETENTION_DAYS = 396;

export type DeviceDay = { day: string; passes: number; at_risk: number; fails: number; no_evidence: number; overdue: number };

const DAY_MS = 24 * 60 * 60 * 1000;
const ymd = (ms: number) => new Date(ms).toISOString().slice(0, 10);

type ReadError = { code?: string; message: string };

export async function readDeviceHistory(
  db: SupabaseClient,
  owner: string,
  days: HistoryDays,
  now: Date
): Promise<{ ok: true; days: DeviceDay[] } | { ok: false; error: ReadError }> {
  const from = ymd(now.getTime() - (days - 1) * DAY_MS);
  const { data, error } = await db.rpc("agent_device_history", { p_owner: owner, p_from: from, p_to: ymd(now.getTime()) });
  if (error) return { ok: false, error };
  const rows = ((data ?? []) as Record<string, unknown>[]).map((r) => ({
    day: String(r.day),
    passes: Number(r.passes),
    at_risk: Number(r.at_risk),
    fails: Number(r.fails),
    no_evidence: Number(r.no_evidence),
    overdue: Number(r.overdue),
  }));
  // Nothing has ever reported: that isn't a history of silence.
  return { ok: true, days: rows.some((r) => r.passes + r.at_risk + r.fails > 0) || rows.length > 7 ? rows : [] };
}
