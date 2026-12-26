// Watches what a penetration test found after a retest showed it fixed
// (docs/WORK-LIST.md). The customer's own regular scans already look for the
// same check on the same system, so this only reads what they recorded
// (finding_lifecycle). It sends no traffic and starts no scan.
//
// Back means the scanner first saw it after the retest. One the scanner never
// stopped reporting (a version number that doesn't show a patch, say) proves
// nothing about the fix, so it stays the scan's own finding. The lifecycle keeps
// the old first-seen date for one that was gone for under a week, so that is the
// scan's finding too. Nothing is ever said about one that hasn't been seen: no
// scan may have looked.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isTriageActive, loadTriageForOwner, triageKey } from "./findingTriage";
import { chunk, readAllRows } from "./pagedRead";

export type FixedFinding = { id: string; host: string; check_id: string; retestedAt: string | null };
/** `at`: when a scan first saw it after the retest. `seenAt`: when one last did. */
export type Returned = { at: string; seenAt: string };
type Seen = { id: string; target_host: string; check_id: string; first_seen_at: string; last_seen_at: string };

/** The fixed findings that are back, by finding id. Throws when it couldn't be read. */
export async function findReturned(sb: SupabaseClient, ownerId: string, fixed: readonly FixedFinding[], now: Date = new Date()): Promise<Map<string, Returned>> {
  const out = new Map<string, Returned>();
  const seen = new Map<string, Seen>();
  for (const ids of chunk([...new Set(fixed.map((f) => f.check_id))].filter((id) => !id.startsWith("manual:")))) {
    const read = await readAllRows<Seen>(() => sb.from("finding_lifecycle").select("id, target_host, check_id, first_seen_at, last_seen_at").eq("owner", ownerId).in("check_id", ids).is("resolved_at", null));
    if (!read.ok) throw new Error(read.error.message);
    for (const r of read.rows) seen.set(triageKey(r.target_host, r.check_id), r);
  }
  for (const f of fixed) {
    const row = seen.get(triageKey(f.host, f.check_id));
    if (row && f.retestedAt && Date.parse(row.first_seen_at) > Date.parse(f.retestedAt)) out.set(f.id, { at: row.first_seen_at, seenAt: row.last_seen_at });
  }
  if (out.size === 0) return out;
  // Their own decision about the scan's finding (a false positive, an accepted risk) settles this one too.
  const triage = await loadTriageForOwner(sb, ownerId);
  if (triage.error) throw new Error(triage.error);
  const settled = new Set(triage.rows.filter((r) => isTriageActive(r, now)).map((r) => triageKey(r.target_host, r.check_id)));
  for (const f of fixed) if (settled.has(triageKey(f.host, f.check_id))) out.delete(f.id);
  return out;
}
