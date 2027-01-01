// How old the information behind the answers is: when each list was last read
// in full, and when the answers were last worked out from it. From the runs
// the jobs record (watermark.ts), where only a run without errors counts.
import type { SupabaseClient } from "@supabase/supabase-js";
import { escapeHtml } from "../email";
import { readThreatSwitches } from "./config";
import { hoursSince, readRun, RUN_JOBS, STALE_AFTER_HOURS, staleness, type RunJob, type Staleness } from "./watermark";

export type SourceKey = "exploited" | "vendors" | "answers";
export type SourceFreshness = {
  key: SourceKey;
  /** The last run that worked; null when none has, or when we couldn't look. */
  at: string | null;
  /** `unknown`: the record couldn't be read, which isn't the same as late. */
  state: "fresh" | "late" | "unknown";
};

const JOBS: Record<SourceKey, RunJob> = { exploited: RUN_JOBS.exploitedList, vendors: RUN_JOBS.vendorAdvisories, answers: RUN_JOBS.engine };

export async function loadSourceFreshness(supabase: SupabaseClient, now: Date = new Date()): Promise<SourceFreshness[]> {
  return Promise.all(
    (Object.keys(JOBS) as SourceKey[]).map(async (key): Promise<SourceFreshness> => {
      try {
        const { row, migrationPending } = await readRun(supabase, JOBS[key]);
        if (migrationPending) return { key, at: null, state: "unknown" };
        const hours = hoursSince(row?.last_success_at ?? null, now);
        return { key, at: row?.last_success_at ?? null, state: hours !== null && hours < STALE_AFTER_HOURS ? "fresh" : "late" };
      } catch (err) {
        console.error(`[threatWatch] freshness (${key}) couldn't be read: ${(err as Error).message}`);
        return { key, at: null, state: "unknown" };
      }
    })
  );
}

// ---- For us: the admin Threats tab and the daily email. Never shown to a customer, as an error can name our tables.

const NAMES: Record<SourceKey, string> = { exploited: "The exploited-flaws list check", vendors: "The vendor advisories check", answers: "The Threat Watch engine" };

/** `lastError` is what the last try failed with; null when it worked. */
export type RunHealth = Staleness & { key: SourceKey; lastError: string | null };

/** Each source and the engine. Null before the migration; throws when the record can't be read. */
export async function loadRunHealth(supabase: SupabaseClient, now: Date = new Date()): Promise<RunHealth[] | null> {
  // Switched off in the admin Threats tab, the advisories aren't read on purpose. Switches we can't read count as on.
  const off = await readThreatSwitches(supabase);
  const keys = (Object.keys(JOBS) as SourceKey[]).filter((key) => key !== "vendors" || !off?.has("threat_watch.advisory_seed"));
  const runs = await Promise.all(keys.map((key) => readRun(supabase, JOBS[key])));
  if (runs.some((r) => r.migrationPending)) return null;
  return runs.map(({ row }, i) => ({ key: keys[i], ...staleness(row?.last_success_at ?? null, now, STALE_AFTER_HOURS, NAMES[keys[i]]), lastError: row?.last_error ?? null }));
}

/** The daily email to us about whatever is late; null when nothing is. */
export function lateEmail(health: RunHealth[]): { subject: string; html: string } | null {
  const late = health.filter((h) => h.stale);
  if (late.length === 0) return null;
  const engine = late.some((h) => h.key === "answers");
  const sources = late.map((h) => (h.key === "exploited" ? "exploited-flaws list" : "vendor advisories")).join(" and ");
  const effect = engine
    ? "Customers' \"Am I affected?\" answers are going stale."
    : "The automatic list on the Threats page is getting out of date, and the coverage panel tells customers so.";
  return {
    subject: engine ? "Threat Watch engine hasn't run for over 12 hours" : `Threat Watch: ${sources} not read for over 12 hours`,
    html: `${late.map((h) => `<p>${h.message}${h.lastError ? ` Last error: ${escapeHtml(h.lastError)}` : ""}</p>`).join("")}<p>${effect} Check the "Emerging Threat Alerts" and "Device inventory match" workflow runs in GitHub Actions.</p>`,
  };
}
