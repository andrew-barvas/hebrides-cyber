// Saving a report takes several writes: the row, then its findings, then the
// copy kept for the customer. A save holds the report while it runs
// (save_started_at, migration 124), so nobody can publish, rebuild or confirm
// reading something half written. The hold lapses if a save dies part way.
import type { SupabaseClient } from "@supabase/supabase-js";
import type { Loaded } from "./engagementProgress";

export type ReportTable = "engagement_reports" | "lookout_reports";
type HeldReport = { status: string; updated_at?: string | null; save_started_at?: string | null };

const HOLD_MS = 5 * 60_000;
export const BEING_SAVED = "This report is being saved by someone else. Wait a moment, reload and try again.";

export const isBeingSaved = (r: HeldReport, now = Date.now()): boolean => Boolean(r.save_started_at) && now - Date.parse(r.save_started_at!) < HOLD_MS;

/** Holds the report if it is still as `row` was read. Null: it has changed since. Otherwise the token endSave needs. */
export async function startSave(admin: SupabaseClient, table: ReportTable, id: string, row: HeldReport, changes: Record<string, unknown> = {}): Promise<Loaded<string | null>> {
  const token = new Date().toISOString();
  let hold = admin.from(table).update({ ...changes, updated_at: token, save_started_at: token }).eq("id", id).eq("status", row.status);
  if (row.updated_at) hold = hold.eq("updated_at", row.updated_at);
  const { data, error } = await hold.select("id").maybeSingle();
  return error ? { ok: false, error } : { ok: true, data: data ? token : null };
}

/** Lets the report go and makes the last change to it. A new updated_at: what somebody opened during the save isn't the finished report. */
export async function endSave(admin: SupabaseClient, table: ReportTable, id: string, token: string, changes: Record<string, unknown> = {}): Promise<Loaded<Record<string, unknown>>> {
  const updated_at = new Date(Math.max(Date.now(), Date.parse(token) + 1)).toISOString();
  const { data, error } = await admin.from(table).update({ ...changes, updated_at, save_started_at: null }).eq("id", id).eq("save_started_at", token).select("*").maybeSingle();
  if (error) return { ok: false, error };
  return data ? { ok: true, data: data as Record<string, unknown> } : { ok: false, error: { message: "the save took too long and someone else has changed the report. Reload and check it" } };
}
