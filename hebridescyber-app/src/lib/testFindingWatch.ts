// Watches what a penetration test found after a retest showed it fixed
// (docs/WORK-LIST.md). The customer's own regular scans already look for the
// same check on the same system, so this only reads what they recorded
// (finding_lifecycle). It sends no traffic and starts no scan.
//
// A finding a person described by hand has no check behind it, so no scan can
// say whether it is back. Nothing is shown for those: silence isn't "clear".
import type { SupabaseClient } from "@supabase/supabase-js";
import { chunk, readAllRows } from "./pagedRead";

export type FixedFinding = { id: string; host: string; check_id: string; retestedAt: string | null };
/** `returned`: a scan after the retest saw it. `clear`: a scan after the retest looked and didn't. */
export type Watched = { state: "returned" | "clear"; at: string };
type Seen = { id: string; target_host: string; check_id: string; last_seen_at: string; resolved_at: string | null };

/** By finding id. One no scan has answered for since its retest isn't in it. Throws when it couldn't be read. */
export async function watchFixed(sb: SupabaseClient, ownerId: string, fixed: readonly FixedFinding[]): Promise<Map<string, Watched>> {
  const out = new Map<string, Watched>();
  const seen = new Map<string, Seen>();
  for (const ids of chunk([...new Set(fixed.map((f) => f.check_id))].filter((id) => !id.startsWith("manual:")))) {
    const read = await readAllRows<Seen>(() => sb.from("finding_lifecycle").select("id, target_host, check_id, last_seen_at, resolved_at").eq("owner", ownerId).in("check_id", ids));
    if (!read.ok) throw new Error(read.error.message);
    for (const r of read.rows) seen.set(`${r.target_host.toLowerCase()} ${r.check_id}`, r);
  }
  for (const f of fixed) {
    const row = seen.get(`${f.host.toLowerCase()} ${f.check_id}`);
    if (!row || !f.retestedAt) continue;
    const at = row.resolved_at ?? row.last_seen_at;
    if (Date.parse(at) > Date.parse(f.retestedAt)) out.set(f.id, { state: row.resolved_at ? "clear" : "returned", at });
  }
  return out;
}
