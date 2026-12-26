// Which scans and scan jobs were a recheck: "Check it's fixed" (migration 097)
// or a same-day KEV recheck (E-79, migration 098), or one finding's (migration 120).
// A recheck is a narrowed scan of one site: it isn't that day's scan, and
// comparing a full scan with it would make every old finding look new. No
// server imports: the browser reads its own rows through RLS.
import type { SupabaseClient } from "@supabase/supabase-js";

export type RecheckRuns = { jobIds: ReadonlySet<string>; scanIds: ReadonlySet<string> };

type RunRow = { scan_job_id: string | null; scan_id: string | null };

/** One kind's recent rechecks; none when its table can't be read, so one kind never hides the other. */
async function runsFrom(supabase: SupabaseClient, table: "threat_rechecks" | "exposure_rechecks", ownerId?: string): Promise<RunRow[]> {
  try {
    let query = supabase.from(table).select("scan_job_id, scan_id");
    if (ownerId) query = query.eq("owner", ownerId);
    const { data, error } = await query.order("requested_at", { ascending: false }).limit(500);
    return error || !Array.isArray(data) ? [] : (data as RunRow[]);
  } catch {
    return [];
  }
}

/** Recent rechecks of one finding: the job says so itself, there is no table of them. */
async function findingRuns(supabase: SupabaseClient, ownerId?: string): Promise<RunRow[]> {
  try {
    let query = supabase.from("scan_jobs").select("id, scan_id").not("retest_check_ids", "is", null);
    if (ownerId) query = query.eq("owner", ownerId);
    const { data, error } = await query.order("created_at", { ascending: false }).limit(500);
    return error || !Array.isArray(data) ? [] : (data as Array<{ id: string; scan_id: string | null }>).map((j) => ({ scan_job_id: j.id, scan_id: j.scan_id }));
  } catch {
    return [];
  }
}

/**
 * The account's recent rechecks (everything the caller can see, without an
 * owner). Never throws: if they can't be read, every scan counts as an
 * ordinary one, as it did before rechecks existed.
 */
export async function recentRecheckRuns(supabase: SupabaseClient, ownerId?: string): Promise<RecheckRuns> {
  const rows = (await Promise.all([runsFrom(supabase, "threat_rechecks", ownerId), runsFrom(supabase, "exposure_rechecks", ownerId), findingRuns(supabase, ownerId)])).flat();
  return {
    jobIds: new Set(rows.flatMap((r) => (r.scan_job_id ? [r.scan_job_id] : []))),
    scanIds: new Set(rows.flatMap((r) => (r.scan_id ? [r.scan_id] : []))),
  };
}
