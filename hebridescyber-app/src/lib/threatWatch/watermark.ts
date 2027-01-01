// Catch-up for missed cron runs (docs/THREAT-WATCH.md §10.3). GitHub skips
// and delays scheduled workflows without warning, so every window is measured
// from the last run that succeeded (threat_watch_runs), never a fixed
// look-back: a skipped run is covered by the next one.
//
// The maths is pure; readRun/recordRun are the two reads and writes.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "../dbErrors";
import { KEV_LOOKBACK_DAYS } from "../emergingThreats";

const HOUR_MS = 60 * 60 * 1000;
const DAY_MS = 24 * HOUR_MS;

/** threat_watch_runs.job names. */
export const RUN_JOBS = { engine: "engine", fullSweep: "engine_full_sweep", emergingThreats: "emerging_threats", alerts: "alerts", exploitedList: "exploited_list", vendorAdvisories: "vendor_advisories" } as const;
export type RunJob = (typeof RUN_JOBS)[keyof typeof RUN_JOBS];

/** The run that hasn't succeeded for this long is reported to the admin. */
export const STALE_AFTER_HOURS = 12;
/** A scheduled run skips itself when another succeeded this recently (the backup cron line). */
export const RECENT_SUCCESS_HOURS = 2;
/** Every account is re-evaluated at least this often, so a silent agent turns stale on time. */
export const FULL_SWEEP_HOURS = 24;
/** With no watermark yet, catch up this far back. */
export const FIRST_RUN_LOOKBACK_DAYS = 7;
/** The KEV window never grows past this, however long the job was down. */
export const MAX_KEV_LOOKBACK_DAYS = 30;

/**
 * The KEV look-back for E-68 and the catalogue drafts:
 * max(3 days, now − last_success_at + 6 hours), in whole days.
 */
export function kevLookbackDays(lastSuccessAt: string | null, now: Date): number {
  if (!lastSuccessAt || Number.isNaN(Date.parse(lastSuccessAt))) return KEV_LOOKBACK_DAYS;
  const windowMs = now.getTime() - Date.parse(lastSuccessAt) + 6 * HOUR_MS;
  return Math.min(MAX_KEV_LOOKBACK_DAYS, Math.max(KEV_LOOKBACK_DAYS, Math.ceil(windowMs / DAY_MS)));
}

/**
 * Changes since this moment are re-evaluated: an hour before the last
 * success (a scan that finished while that run was reading is not missed),
 * or FIRST_RUN_LOOKBACK_DAYS on the first run.
 */
export function catchUpSince(lastSuccessAt: string | null, now: Date): string {
  const last = lastSuccessAt ? Date.parse(lastSuccessAt) : Number.NaN;
  const since = Number.isNaN(last) ? now.getTime() - FIRST_RUN_LOOKBACK_DAYS * DAY_MS : last - HOUR_MS;
  return new Date(since).toISOString();
}

export function hoursSince(at: string | null, now: Date): number | null {
  if (!at || Number.isNaN(Date.parse(at))) return null;
  return (now.getTime() - Date.parse(at)) / HOUR_MS;
}

/** Did another run succeed recently enough that a scheduled backup run can stop? */
export function succeededRecently(lastSuccessAt: string | null, now: Date, hours = RECENT_SUCCESS_HOURS): boolean {
  const h = hoursSince(lastSuccessAt, now);
  return h !== null && h >= 0 && h < hours;
}

export function fullSweepDue(lastFullSweepAt: string | null, now: Date): boolean {
  const h = hoursSince(lastFullSweepAt, now);
  return h === null || h >= FULL_SWEEP_HOURS;
}

export type Staleness = { stale: boolean; lastSuccessAt: string | null; hoursSince: number | null; message: string };

/** The admin's view of a job's runs (§10.3 staleness check): the engine's, or the one named. */
export function staleness(lastSuccessAt: string | null, now: Date, limitHours = STALE_AFTER_HOURS, what = "The Threat Watch engine"): Staleness {
  const h = hoursSince(lastSuccessAt, now);
  if (h === null) return { stale: true, lastSuccessAt: null, hoursSince: null, message: `${what} has never completed a run.` };
  const rounded = Math.floor(h);
  if (h >= limitHours) return { stale: true, lastSuccessAt, hoursSince: h, message: `${what} last completed a run ${rounded} hours ago (limit ${limitHours}).` };
  return { stale: false, lastSuccessAt, hoursSince: h, message: `${what} last completed a run ${rounded < 1 ? "under an hour" : `${rounded} hour${rounded === 1 ? "" : "s"}`} ago.` };
}

export type RunRow = { job: string; last_success_at: string | null; last_started_at: string | null; last_error: string | null };

/** The run's row; null when it has never run. Throws on a read failure, except before migration 093. */
export async function readRun(supabase: SupabaseClient, job: RunJob): Promise<{ row: RunRow | null; migrationPending: boolean }> {
  const { data, error } = await supabase.from("threat_watch_runs").select("job, last_success_at, last_started_at, last_error").eq("job", job).maybeSingle();
  if (error) {
    if (isMissingSchemaError(error)) return { row: null, migrationPending: true };
    throw new Error(`Could not read the ${job} watermark: ${error.message}`);
  }
  return { row: (data as RunRow | null) ?? null, migrationPending: false };
}

/** What a customer is told about the engine's runs: never the error's text, which names our tables. */
export type CheckRun = { lastFinishedAt: string | null; late: boolean; failed: boolean };

export function customerCheckRun(row: RunRow | null, now: Date): CheckRun {
  const lastFinishedAt = row?.last_success_at ?? null;
  return { lastFinishedAt, late: staleness(lastFinishedAt, now).stale, failed: Boolean(row?.last_error) };
}

/** Null when it can't be read: the board is still worth showing, so this never fails it. */
export async function readCustomerCheckRun(supabase: SupabaseClient, now = new Date()): Promise<CheckRun | null> {
  try {
    const { row, migrationPending } = await readRun(supabase, RUN_JOBS.engine);
    return migrationPending ? null : customerCheckRun(row, now);
  } catch (err) {
    console.error("[threat watch]", (err as Error).message);
    return null;
  }
}

/** Stamps a start, a success (the watermark moves) or a failure (it doesn't). */
export async function recordRun(supabase: SupabaseClient, job: RunJob, update: { startedAt?: string; succeededAt?: string; error?: string | null }): Promise<string | null> {
  const row: Record<string, unknown> = { job, updated_at: new Date().toISOString() };
  if (update.startedAt) row.last_started_at = update.startedAt;
  if (update.succeededAt) row.last_success_at = update.succeededAt;
  if (update.error !== undefined) row.last_error = update.error ? update.error.slice(0, 1000) : null;
  const { error } = await supabase.from("threat_watch_runs").upsert(row, { onConflict: "job" });
  return error ? `Could not record the ${job} run: ${error.message}` : null;
}
