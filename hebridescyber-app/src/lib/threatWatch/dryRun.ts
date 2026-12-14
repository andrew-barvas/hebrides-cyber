// Curator dry run (docs/THREAT-WATCH.md §4.1): "this version would make N
// assets Exposed and M Possibly exposed across K accounts", counts only.
//
// Phase 1 stub: the exposure engine arrives in phase 2, so until then the
// counts are E-68's existing matches for the threat's CVEs
// (emerging_threat_alerts: "affected" counts as Exposed, "possibly_affected"
// as Possibly exposed), skipping kit alerts the customer has since cleared.
// Only E-68's window is covered, which the admin tab says.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "../dbErrors";

export type DryRunCounts = { exposed: number; possiblyExposed: number; accounts: number; matchedCves: string[]; engine: "e68_stub" };

type AlertRow = { owner: string; target_host: string; cve_id: string; confidence: string };

/** Pure: one verdict per (account, asset), the strongest across the threat's CVEs. */
export function summariseMatches(rows: AlertRow[]): DryRunCounts {
  const best = new Map<string, "exposed" | "possibly">();
  const owners = new Set<string>();
  const cves = new Set<string>();
  for (const r of rows) {
    const verdict = r.confidence === "affected" ? "exposed" : r.confidence === "possibly_affected" ? "possibly" : null;
    if (!verdict) continue;
    const key = `${r.owner}|${r.target_host}`;
    if (best.get(key) !== "exposed") best.set(key, verdict);
    owners.add(r.owner);
    cves.add(r.cve_id);
  }
  let exposed = 0;
  for (const v of best.values()) if (v === "exposed") exposed++;
  return { exposed, possiblyExposed: best.size - exposed, accounts: owners.size, matchedCves: [...cves].sort(), engine: "e68_stub" };
}

export async function dryRunCounts(supabase: SupabaseClient, cveIds: string[]): Promise<{ ok: true; counts: DryRunCounts } | { ok: false; status: number; error: string }> {
  if (cveIds.length === 0) return { ok: true, counts: summariseMatches([]) };
  const { data, error } = await supabase
    .from("emerging_threat_alerts")
    .select("owner, target_host, cve_id, confidence")
    .in("cve_id", cveIds)
    .is("cleared_at", null)
    .limit(10000);
  if (error) {
    if (isMissingSchemaError(error)) return { ok: true, counts: summariseMatches([]) };
    return { ok: false, status: 500, error: error.message };
  }
  return { ok: true, counts: summariseMatches((data ?? []) as AlertRow[]) };
}
