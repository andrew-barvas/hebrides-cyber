// "What we can't see" (docs/THREAT-WATCH.md §3.8): the gaps behind a Not
// seen. Four lists, each read on its own: one that can't be read says so and
// leaves the others standing, because an empty list here reads as "no gaps".
import type { SupabaseClient } from "@supabase/supabase-js";
import { webHostKey } from "../assetRegister/keys";
import { isMissingSchemaError } from "../dbErrors";
import { kitItemName } from "../kitWatch/evaluate";
import { loadExposureGroups } from "./exposureList";
import { PAGE_ROWS, readAllById } from "../pagedRead";
import { recentRecheckRuns } from "./recheckRuns";

const DAY_MS = 24 * 60 * 60 * 1000;
export const SITE_GAP_DAYS = 14;
export const DEVICE_GAP_DAYS = 7;
/** Shown per list. The count beside it is the whole number. */
export const GAP_LIST_MAX = 50;

export type CoverageGap = {
  kind: "sites" | "devices" | "kit" | "errors";
  /** Null: this one couldn't be read. Never shown as none. */
  total: number | null;
  items: Array<{ label: string; /** The last time we saw it, or null for never. */ lastSeenAt: string | null }>;
};

export type Coverage = { gaps: CoverageGap[]; /** False when any list couldn't be read. */ complete: boolean };

type Items = CoverageGap["items"];
const oldestFirst = (a: Items[number], b: Items[number]) => (a.lastSeenAt ?? "").localeCompare(b.lastSeenAt ?? "") || a.label.localeCompare(b.label);

/** Websites we should be scanning, or have scanned, with no completed scan in 14 days. */
async function siteGaps(supabase: SupabaseClient, ownerId: string, now: Date): Promise<Items> {
  const since = new Date(now.getTime() - SITE_GAP_DAYS * DAY_MS).toISOString();
  const [targets, known, scans, rechecks] = await Promise.all([
    readAllById<{ id: string; target_url: string }>((after) => {
      let q = supabase.from("monitored_targets").select("id, target_url").eq("owner", ownerId);
      if (after) q = q.gt("id", after);
      return q.order("id", { ascending: true }).limit(PAGE_ROWS);
    }),
    readAllById<{ id: string; asset_key: string; last_seen_at: string | null }>((after) => {
      let q = supabase.from("threat_assets").select("id, asset_key, last_seen_at").eq("owner", ownerId).eq("kind", "web_host");
      if (after) q = q.gt("id", after);
      return q.order("id", { ascending: true }).limit(PAGE_ROWS);
    }),
    readAllById<{ id: string; target_url: string }>((after) => {
      let q = supabase.from("scans").select("id, target_url").eq("owner", ownerId).eq("status", "completed").gte("created_at", since);
      if (after) q = q.gt("id", after);
      return q.order("id", { ascending: true }).limit(PAGE_ROWS);
    }),
    recentRecheckRuns(supabase, ownerId),
  ]);
  if (!targets.ok) throw new Error(targets.error.message);
  if (!known.ok) throw new Error(known.error.message);
  if (!scans.ok) throw new Error(scans.error.message);
  // "Check it's fixed" reads a few versions. It isn't a scan of the site.
  const scanned = new Set(scans.rows.filter((s) => !rechecks.scanIds.has(s.id)).map((s) => webHostKey(s.target_url)));
  const lastSeen = new Map(known.rows.map((a) => [a.asset_key, a.last_seen_at]));
  const hosts = new Set([...targets.rows.flatMap((t) => webHostKey(t.target_url) ?? []), ...lastSeen.keys()]);
  return [...hosts].filter((h) => !scanned.has(h)).map((h) => ({ label: h, lastSeenAt: lastSeen.get(h) ?? null }));
}

async function deviceGaps(supabase: SupabaseClient, ownerId: string, now: Date): Promise<Items> {
  const { data, error } = await supabase.from("agent_devices").select("name, last_seen_at").eq("owner", ownerId).is("revoked_at", null).limit(PAGE_ROWS);
  if (error) {
    if (isMissingSchemaError(error)) return [];
    throw new Error(error.message);
  }
  const before = now.getTime() - DEVICE_GAP_DAYS * DAY_MS;
  return ((data ?? []) as Array<{ name: string; last_seen_at: string | null }>)
    .filter((d) => d.last_seen_at === null || Date.parse(d.last_seen_at) < before)
    .map((d) => ({ label: d.name, lastSeenAt: d.last_seen_at }));
}

async function kitGaps(supabase: SupabaseClient, ownerId: string): Promise<Items> {
  const { data, error } = await supabase.from("kit_items").select("id, owner, catalogue_id, other_name, label, model, version").eq("owner", ownerId).is("version", null).limit(PAGE_ROWS);
  if (error) {
    if (isMissingSchemaError(error)) return [];
    throw new Error(error.message);
  }
  return ((data ?? []) as Array<Parameters<typeof kitItemName>[0]>).map((k) => ({ label: kitItemName(k) || "Office kit", lastSeenAt: null }));
}

/** Assets with at least one Couldn't check, counted through the same filter the list uses. */
async function errorGaps(supabase: SupabaseClient, ownerId: string, now: Date): Promise<Items> {
  const r = await loadExposureGroups(supabase, { ownerId, viewerId: ownerId, now }, { verdict: ["error"] }, "asset");
  if (!r.ok) throw new Error(r.error);
  return r.groups.map((g) => ({ label: g.label ?? "Unknown asset", lastSeenAt: null }));
}

export async function loadCoverage(supabase: SupabaseClient, ownerId: string, now: Date = new Date()): Promise<Coverage> {
  const read = async (kind: CoverageGap["kind"], items: Promise<Items>): Promise<CoverageGap> => {
    try {
      const all = (await items).sort(oldestFirst);
      return { kind, total: all.length, items: all.slice(0, GAP_LIST_MAX) };
    } catch (err) {
      console.error(`[threatWatch] coverage (${kind}) couldn't be read: ${(err as Error).message}`);
      return { kind, total: null, items: [] };
    }
  };
  const gaps = await Promise.all([
    read("sites", siteGaps(supabase, ownerId, now)),
    read("devices", deviceGaps(supabase, ownerId, now)),
    read("kit", kitGaps(supabase, ownerId)),
    read("errors", errorGaps(supabase, ownerId, now)),
  ]);
  return { gaps, complete: gaps.every((g) => g.total !== null) };
}
