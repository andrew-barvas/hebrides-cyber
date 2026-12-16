// The fix tracker's housekeeping, run by src/scripts/run-threat-watch.ts after
// the engine and before the alerts (docs/THREAT-WATCH.md §4.2, §4.3, §5.5):
//   - settle rechecks whose job finished without being settled
//   - reopen accepted risks whose time has run out
//   - stamp sla_breached_at on open exposures past their deadline
// Each part carries on if another fails; every error is returned, so the run
// exits 1.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "../dbErrors";
import { sweepRechecks } from "./recheck";
import { expireAcceptances } from "./riskAcceptance";
import type { ExposureStatus } from "./transitions";

/** Statuses whose deadline is running. An accepted risk's is paused until it expires. */
export const DEADLINE_STATUSES: readonly ExposureStatus[] = ["open", "in_progress", "patched_unverified", "risk_requested"];

export type SweepSummary = { rechecksSettled: number; risksExpired: number; breachesStamped: number; errors: string[] };

export async function stampBreaches(supabase: SupabaseClient, now: Date): Promise<{ stamped: number; errors: string[] }> {
  const nowIso = now.toISOString();
  const { data, error } = await supabase
    .from("threat_exposures")
    .update({ sla_breached_at: nowIso })
    .in("status", [...DEADLINE_STATUSES])
    .lt("due_at", nowIso)
    .is("sla_breached_at", null)
    .select("id, owner, due_at");
  if (error) return { stamped: 0, errors: isMissingSchemaError(error) ? [] : [`Could not stamp missed deadlines: ${error.message}`] };
  const rows = (data ?? []) as Array<{ id: string; owner: string; due_at: string }>;
  if (rows.length === 0) return { stamped: 0, errors: [] };
  const events = rows.map((r) => ({ exposure_id: r.id, owner: r.owner, actor: null, at: nowIso, kind: "deadline_missed", from_value: null, to_value: null, detail: { due_at: r.due_at } }));
  const errors: string[] = [];
  for (let i = 0; i < events.length; i += 500) {
    const { error: eventError } = await supabase.from("threat_exposure_events").insert(events.slice(i, i + 500));
    if (eventError) errors.push(`Could not log missed deadlines: ${eventError.message}`);
  }
  return { stamped: rows.length, errors };
}

export async function runFixTrackerSweep(supabase: SupabaseClient, now: Date = new Date()): Promise<SweepSummary> {
  const rechecks = await sweepRechecks(supabase, now);
  const risks = await expireAcceptances(supabase, now);
  const breaches = await stampBreaches(supabase, now);
  return { rechecksSettled: rechecks.settled, risksExpired: risks.expired, breachesStamped: breaches.stamped, errors: [...rechecks.errors, ...risks.errors, ...breaches.errors] };
}
