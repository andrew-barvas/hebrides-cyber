// Curator dry run (docs/THREAT-WATCH.md §4.1): "this version would make N
// assets Exposed and M Possibly exposed across K accounts", counts only.
//
// Phase 2: the real engine. The saved draft's rules are evaluated, in memory,
// against every asset the engine has recorded (threat_assets.facts: what each
// asset looked like at its last good check). Nothing is written. Two limits,
// which the admin tab states:
//   - only assets the engine has already seen count (accounts it hasn't
//     evaluated yet, and websites never scanned, don't);
//   - a device whose software list was too long to store in full is
//     evaluated on the stored part (`truncatedDevices`).
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "../dbErrors";
import type { AssetFacts, ObservedAsset } from "./assets";
import type { MatchRule } from "./catalogue";
import { evaluateThreat, SOURCE_ASSET_KIND } from "./engine";
import type { AssetKind } from "./reasons";

export type DryRunCounts = {
  exposed: number;
  possiblyExposed: number;
  accounts: number;
  assetsEvaluated: number;
  truncatedDevices: number;
  engine: "exposure_engine";
};

type StoredAssetRow = { owner: string; kind: AssetKind; asset_key: string; label: string; facts: AssetFacts | null; last_seen_at: string | null };

const PAGE = 1000;
/** The most assets one dry run reads. */
export const DRY_RUN_MAX_ASSETS = 50_000;

/** Pure: the counts for a set of rules against stored assets. */
export function countDryRun(rules: MatchRule[], rows: StoredAssetRow[]): DryRunCounts {
  const counts: DryRunCounts = { exposed: 0, possiblyExposed: 0, accounts: 0, assetsEvaluated: 0, truncatedDevices: 0, engine: "exposure_engine" };
  const owners = new Set<string>();
  const byOwner = new Map<string, ObservedAsset[]>();
  for (const r of rows) {
    const facts = r.facts && typeof r.facts === "object" ? r.facts : {};
    if (facts.device?.softwareTruncated) counts.truncatedDevices++;
    const asset: ObservedAsset = { kind: r.kind, key: r.asset_key, label: r.label, health: { state: "ok" }, observedAt: r.last_seen_at, facts };
    byOwner.set(r.owner, [...(byOwner.get(r.owner) ?? []), asset]);
  }
  for (const [owner, assets] of byOwner) {
    for (const a of evaluateThreat({ version: 1, rules }, assets)) {
      counts.assetsEvaluated++;
      if (a.verdict === "exposed") counts.exposed++;
      else if (a.verdict === "possibly_exposed") counts.possiblyExposed++;
      else continue;
      owners.add(owner);
    }
  }
  counts.accounts = owners.size;
  return counts;
}

export async function dryRunCounts(supabase: SupabaseClient, draft: { rules: MatchRule[] }): Promise<{ ok: true; counts: DryRunCounts } | { ok: false; status: number; error: string }> {
  if (draft.rules.length === 0) return { ok: true, counts: countDryRun([], []) };
  const kinds = [...new Set(draft.rules.map((r) => SOURCE_ASSET_KIND[r.source]))];
  const rows: StoredAssetRow[] = [];
  for (let from = 0; from < DRY_RUN_MAX_ASSETS; from += PAGE) {
    const { data, error } = await supabase
      .from("threat_assets")
      .select("owner, kind, asset_key, label, facts, last_seen_at")
      .in("kind", kinds)
      .order("id")
      .range(from, from + PAGE - 1);
    if (error) {
      if (isMissingSchemaError(error)) return { ok: true, counts: countDryRun([], []) };
      return { ok: false, status: 500, error: error.message };
    }
    const page = (data ?? []) as StoredAssetRow[];
    rows.push(...page);
    if (page.length < PAGE) break;
  }
  return { ok: true, counts: countDryRun(draft.rules, rows) };
}
