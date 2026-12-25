// Reads the lists compare.ts compares, and records each day's answer in
// asset_list_checks (migration 124). Changes nothing else. A list that can't
// be read is recorded as a failed check, never as a clean one (rule 7).
import type { SupabaseClient } from "@supabase/supabase-js";
import { DEVICE_AGENT_TIER } from "../deviceAgent/access";
import type { OwnerContext } from "../emergingThreatAlerts";
import { KIT_WATCH_TIER } from "../kitWatch/tier";
import { readAllRows, type ReadAll } from "../pagedRead";
import { latestHostScans, sourceAllowed } from "../threatWatch/observe";
import { cleanDays, compareEstateMap, compareThreatWatch, type CheckDay, type InventoryHost, type ListComparison, type ThreatRow } from "./compare";
import { webHostKey } from "./keys";
import type { RegisterReader } from "./readSwitch";
import { loadExistingAssets } from "./store";

/** Differences kept per check. The counts are always the whole number. */
const DETAIL_MAX = 50;
const KEEP_DAYS = 120;

export type ListCheck = { list: RegisterReader; ok: boolean; unexplained: number; error?: string };

function rowsOf<T>(what: string, read: ReadAll<T>): T[] {
  if (!read.ok) throw new Error(`${what}: ${read.error.message}`);
  return read.rows;
}

async function estateMap(sb: SupabaseClient, owner: string): Promise<ListComparison> {
  // The inventory first: a host found between the two reads is then only in the register for a night.
  const inventory = rowsOf("asset_inventory", await readAllRows<InventoryHost & { id: string }>(() => sb.from("asset_inventory").select("id, hostname, review_state").eq("owner", owner)));
  return compareEstateMap(await loadExistingAssets(sb, owner), inventory);
}

async function threatWatch(sb: SupabaseClient, owner: string, context: OwnerContext | null, now: Date): Promise<ListComparison> {
  const threat = rowsOf("threat_assets", await readAllRows<ThreatRow & { id: string }>(() => sb.from("threat_assets").select("id, kind, asset_key, register_asset_id").eq("owner", owner)));
  const scans = await latestHostScans(sb, owner, now);
  return compareThreatWatch({
    register: await loadExistingAssets(sb, owner),
    threat,
    scannedAt: new Map([...scans].map(([host, s]) => [webHostKey(host) ?? host, s.created_at])),
    covered: { web: context !== null, kit: context !== null && sourceAllowed(context, KIT_WATCH_TIER), devices: context !== null && sourceAllowed(context, DEVICE_AGENT_TIER) },
    now,
  });
}

/** `context` is the account as Threat Watch sees it: null when no plan covers it, "off" when Threat Watch is off and its list isn't checked. */
export async function checkOwner(sb: SupabaseClient, owner: string, context: OwnerContext | null | "off", now: Date): Promise<ListCheck[]> {
  const run = async (list: RegisterReader, compare: () => Promise<ListComparison>): Promise<ListCheck> => {
    let found: ListComparison = { compared: 0, explained: [], unexplained: [] };
    let error: string | undefined;
    try {
      found = await compare();
    } catch (err) {
      error = (err as Error).message;
    }
    const reasons: Record<string, number> = {};
    for (const d of found.explained) reasons[d.reason] = (reasons[d.reason] ?? 0) + 1;
    const row = {
      owner,
      day: now.toISOString().slice(0, 10),
      list,
      ok: error === undefined,
      compared: found.compared,
      explained: found.explained.length,
      unexplained: found.unexplained.length,
      detail: { unexplained: found.unexplained.slice(0, DETAIL_MAX), explained: reasons },
    };
    const saved = await sb.from("asset_list_checks").upsert(row, { onConflict: "owner,day,list" });
    if (saved.error) error ??= `asset_list_checks: ${saved.error.message}`;
    return { list, ok: error === undefined, unexplained: found.unexplained.length, ...(error ? { error } : {}) };
  };
  const checks = [await run("estate_map", () => estateMap(sb, owner))];
  if (context !== "off") checks.push(await run("threat_watch", () => threatWatch(sb, owner, context, now)));
  return checks;
}

/** Clean days so far for a list. Throws when the record can't be read. */
export async function loadCleanDays(sb: SupabaseClient, list: RegisterReader): Promise<number> {
  return cleanDays(rowsOf("asset_list_checks", await readAllRows<CheckDay & { id: string }>(() => sb.from("asset_list_checks").select("id, owner, day, ok, unexplained").eq("list", list))));
}

export async function forgetOldChecks(sb: SupabaseClient, now: Date): Promise<string | null> {
  const before = new Date(now.getTime() - KEEP_DAYS * 24 * 60 * 60 * 1000).toISOString().slice(0, 10);
  const { error } = await sb.from("asset_list_checks").delete().lt("day", before);
  return error ? error.message : null;
}
