// What a scan saw of a site's software, for the readers that match versions
// against threats. A full scan keeps it in scan_results; a recheck
// (versionRecheck.ts, migration 100) keeps the versions it read in
// version_reads, under the scan status 'rechecked'. Only Threat Watch and the
// emerging-threat run read both: everything else wants a site's latest
// *scan*, and asks for 'completed'.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "./dbErrors";
import { chunk } from "./pagedRead";

/** Scan statuses that carry version evidence. */
export const EVIDENCE_STATUSES = ["completed", "rechecked"];

/**
 * `scans` without the rechecks that read no versions: one finding's recheck
 * (findingRecheck.ts) also ends 'rechecked'. Ask before picking a site's latest,
 * or that recheck would hide what its last real scan saw. Throws when it can't be read.
 */
export async function scansWithEvidence<T extends { id: string; status: string }>(supabase: SupabaseClient, scans: T[]): Promise<T[]> {
  const rechecked = scans.filter((s) => s.status === "rechecked").map((s) => s.id);
  const read = new Set<string>();
  for (const ids of chunk(rechecked)) {
    const { data, error } = await supabase.from("version_reads").select("scan_id").in("scan_id", ids);
    if (error && !isMissingSchemaError(error)) throw new Error(error.message);
    for (const r of (data ?? []) as Array<{ scan_id: string }>) read.add(r.scan_id);
  }
  return scans.filter((s) => s.status !== "rechecked" || read.has(s.id));
}

/** Each scan's stored evidence by scan id; a scan with none is absent. Throws when it can't be read. */
export async function loadScanEvidence<T>(supabase: SupabaseClient, scanIds: string[]): Promise<Map<string, T>> {
  const out = new Map<string, T>();
  for (const ids of chunk(scanIds)) {
    const [full, reads] = await Promise.all([
      supabase.from("scan_results").select("scan_id, results").in("scan_id", ids),
      supabase.from("version_reads").select("scan_id, evidence").in("scan_id", ids),
    ]);
    if (full.error) throw new Error(full.error.message);
    // Before migration 100 there are no version reads.
    if (reads.error && !isMissingSchemaError(reads.error)) throw new Error(reads.error.message);
    for (const r of (full.data ?? []) as Array<{ scan_id: string; results: T | null }>) if (r.results) out.set(r.scan_id, r.results);
    for (const r of (reads.data ?? []) as Array<{ scan_id: string; evidence: T | null }>) if (r.evidence) out.set(r.scan_id, r.evidence);
  }
  return out;
}
