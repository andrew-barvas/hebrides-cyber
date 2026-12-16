// Which scans and scan jobs were a "Check it's fixed" recheck (migration 095).
// A recheck is a narrowed scan of one site: it isn't that day's scan, and
// comparing a full scan with it would make every old finding look new. No
// server imports: the browser reads its own rows through RLS.
import type { SupabaseClient } from "@supabase/supabase-js";

export type RecheckRuns = { jobIds: ReadonlySet<string>; scanIds: ReadonlySet<string> };

/**
 * The account's recent rechecks (everything the caller can see, without an
 * owner). Never throws: if they can't be read, every scan counts as an
 * ordinary one, as it did before rechecks existed.
 */
export async function recentRecheckRuns(supabase: SupabaseClient, ownerId?: string): Promise<RecheckRuns> {
  const none: RecheckRuns = { jobIds: new Set(), scanIds: new Set() };
  try {
    let query = supabase.from("threat_rechecks").select("scan_job_id, scan_id");
    if (ownerId) query = query.eq("owner", ownerId);
    const { data, error } = await query.order("requested_at", { ascending: false }).limit(500);
    if (error || !Array.isArray(data)) return none;
    const rows = data as Array<{ scan_job_id: string; scan_id: string | null }>;
    return { jobIds: new Set(rows.map((r) => r.scan_job_id)), scanIds: new Set(rows.flatMap((r) => (r.scan_id ? [r.scan_id] : []))) };
  } catch {
    return none;
  }
}
