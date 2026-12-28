// The Overview for part of an estate: the sites and assets carrying one tag, or
// carrying none (docs/PULSE.md). Tags belong to the asset register, so this is
// for the plans that have it.
import type { SupabaseClient } from "@supabase/supabase-js";
import { assetRegisterEnabled, assetRegisterGate } from "./assetRegister/access";
import { listTags, type Tag } from "./assetRegister/tags";
import { hostOf } from "./findingLifecycle";
import { PAGE_ROWS, readAllById, readAllRows } from "./pagedRead";

/** The filter for everything without a tag. A tag's own id is a uuid, so it can't be this. */
export const UNTAGGED = "none";

export type PulseScope = {
  hasHost: (host: string | null | undefined) => boolean;
  /** An asset register row, by id. */
  hasAsset: (id: string) => boolean;
  /** A Threat Watch asset. It has its own row and id, and takes the tags of the register asset it is about. */
  hasThreatAsset: (asset: { kind: string; asset_key: string }) => boolean;
};

/** A service has no register entry of its own, so it follows its website's, as on the threats board (migration 101). */
const registerRef = (a: { kind: string; asset_key: string }): string => (a.kind === "service" ? `web_host ${a.asset_key.replace(/:[0-9]+\/[a-z]+$/, "")}` : `${a.kind} ${a.asset_key}`).toLowerCase();

/** The account's tags. Empty when its plan has no asset register. Throws when they can't be read. */
export async function pulseTags(sb: SupabaseClient, ownerId: string): Promise<Tag[]> {
  if (!assetRegisterEnabled()) return [];
  const gate = await assetRegisterGate(sb, ownerId);
  if (gate === "error") throw new Error("plan lookup failed");
  if (gate === "denied") return [];
  const read = await listTags(sb, ownerId);
  if (read.ok) return read.tags;
  if (read.status === 503) return []; // before the tags' migration
  throw new Error(read.error);
}

/** What a tag covers, or with UNTAGGED what no tag does. Throws when it can't be read: part of an answer would look like all of it. */
export async function loadPulseScope(sb: SupabaseClient, ownerId: string, tag: string): Promise<PulseScope> {
  const untagged = tag === UNTAGGED;
  // An asset with several tags has several rows. A page may end among them, and
  // the next starts at the next asset: only which assets are tagged matters.
  const tagged = readAllById<{ id: string }>(async (after) => {
    let q = sb.from("asset_tags").select("asset_id").eq("owner", ownerId);
    if (!untagged) q = q.eq("tag_id", tag);
    if (after) q = q.gt("asset_id", after);
    const { data, error } = await q.order("asset_id", { ascending: true }).limit(PAGE_ROWS);
    return { data: ((data ?? []) as Array<{ asset_id: string }>).map((r) => ({ id: r.asset_id })), error };
  });
  const register = readAllRows<{ id: string; kind: string; asset_key: string }>(() => sb.from("assets").select("id, kind, asset_key").eq("owner", ownerId));
  const [tags, assets] = await Promise.all([tagged, register]);
  if (!tags.ok) throw new Error(tags.error.message);
  if (!assets.ok) throw new Error(assets.error.message);
  const ids = new Set(tags.rows.map((r) => r.id));
  const refs = new Set(assets.rows.filter((a) => ids.has(a.id)).map(registerRef));
  // What isn't on the register yet has no tag, so it counts as untagged.
  return {
    hasHost: (host) => Boolean(host) && refs.has(registerRef({ kind: "web_host", asset_key: host! })) !== untagged,
    hasAsset: (id) => ids.has(id) !== untagged,
    hasThreatAsset: (a) => refs.has(registerRef(a)) !== untagged,
  };
}

/** A web address's host, for a row that keeps the address. */
export const inScope = (scope: PulseScope | null, url: string): boolean => scope === null || scope.hasHost(hostOf(url));
