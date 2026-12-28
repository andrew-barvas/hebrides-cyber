// How old the information behind the answers is: when each list was last read
// in full, and when the answers were last worked out from it. From the runs
// the jobs record (watermark.ts), where only a run without errors counts.
import type { SupabaseClient } from "@supabase/supabase-js";
import { hoursSince, readRun, RUN_JOBS, STALE_AFTER_HOURS, type RunJob } from "./watermark";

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
