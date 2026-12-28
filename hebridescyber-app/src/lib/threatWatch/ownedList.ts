// The automatic list compared with what one account runs, worked out when it's
// asked for (docs/THREAT-WATCH.md §3.8). The comparison is ownedMatches.ts.
// Any failed read is an error: part of the answer could look like good news.
import type { SupabaseClient } from "@supabase/supabase-js";
import { chunk, readAllRows } from "../pagedRead";
import { DAY_MS, WEB_STALE_DAYS } from "./assets";
import { matchOwned, type OwnedAsset, type OwnedMatches } from "./ownedMatches";
import type { AdvisoriesResult } from "./publicAdvisories";
import { listVulns, publicSwitches } from "./publicVulns";

/** A device's stored software list is up to 64 KB, so these are read a few at a time and not without end. */
const ASSET_PAGE = 50;
export const MAX_OWNED_ASSETS = 1000;

export type OwnedList = OwnedMatches & { lastCheckedAt: string | null; lastCheckFailed: boolean; /** False when the account has more assets than we compare in one go. */ allAssets: boolean };

type AssetRow = OwnedAsset & { id: string; last_seen_at: string | null };

async function readAssets(supabase: SupabaseClient, ownerId: string): Promise<{ assets: OwnedAsset[]; all: boolean }> {
  const cutoff = Date.now() - WEB_STALE_DAYS * DAY_MS;
  const assets: OwnedAsset[] = [];
  let after: string | null = null;
  for (let read = 0; read < MAX_OWNED_ASSETS; ) {
    let q = supabase.from("threat_assets").select("id, kind, label, facts, last_seen_at").eq("owner", ownerId);
    if (after) q = q.gt("id", after);
    const { data, error } = await q.order("id", { ascending: true }).limit(ASSET_PAGE);
    if (error) throw new Error(error.message);
    const page = (data ?? []) as AssetRow[];
    if (page.length === 0) return { assets, all: true };
    after = page[page.length - 1].id;
    read += page.length;
    // Office kit is dated by its last edit, not by when it was last there.
    for (const a of page) if (a.facts && (a.kind === "kit_item" || (a.last_seen_at && Date.parse(a.last_seen_at) >= cutoff))) assets.push({ kind: a.kind, label: a.label, facts: a.facts });
  }
  return { assets, all: false };
}

/** The CVEs of every published threat: the board has its own answer for those. */
async function coveredCves(supabase: SupabaseClient): Promise<Set<string>> {
  const threats = await readAllRows<{ id: string }>(() => supabase.from("threats").select("id").eq("status", "published"));
  if (!threats.ok) throw new Error(threats.error.message);
  const covered = new Set<string>();
  for (const ids of chunk(threats.rows.map((t) => t.id))) {
    const cves = await readAllRows<{ id: string; cve_id: string }>(() => supabase.from("threat_cves").select("id, cve_id").in("threat_id", ids));
    if (!cves.ok) throw new Error(cves.error.message);
    for (const c of cves.rows) covered.add(c.cve_id);
  }
  return covered;
}

/** Null while the automatic list is switched off. */
export async function loadOwned(supabase: SupabaseClient, ownerId: string): Promise<AdvisoriesResult<OwnedList | null>> {
  try {
    const switches = await publicSwitches(supabase);
    if (!switches) return { ok: false, error: "the switches couldn't be read" };
    if (!switches.list) return { ok: true, value: null };
    const [list, owned, covered] = await Promise.all([listVulns(supabase), readAssets(supabase, ownerId), coveredCves(supabase)]);
    if (!list.ok) return list;
    return { ok: true, value: { ...matchOwned(list.value.vulns, owned.assets, covered), lastCheckedAt: list.value.lastCheckedAt, lastCheckFailed: list.value.lastCheckFailed, allAssets: owned.all } };
  } catch (err) {
    return { ok: false, error: (err as Error).message };
  }
}
