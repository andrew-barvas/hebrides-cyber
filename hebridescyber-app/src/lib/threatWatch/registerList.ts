// Threat Watch on the asset register (docs/ASSET-REGISTER.md 6.6). The
// register says which assets there are and what they are called; threat_assets
// keeps what was last seen on each, tied to it by register_asset_id
// (migration 124).
//
// Every run ties its rows to the register. With "threat_watch" in
// ONE_ASSET_LIST it also takes the names from there, and adds an asset the
// register lacks. What was found on an asset never depends on the switch, so
// neither do the verdicts.
import type { SupabaseClient } from "@supabase/supabase-js";
import { clipLabel } from "../assetRegister/keys";
import { chunk, readAllRows } from "../pagedRead";
import { registerAssets } from "./registerAssets";
import type { StoredAsset } from "./observe";
import { registerRef } from "./priorityWrite";
import type { AssetKind } from "./reasons";

type RegisterRow = { id: string; kind: AssetKind; asset_key: string; label: string; display_name?: string | null };
type Named = { id: string; kind: AssetKind; asset_key: string; label: string };
type Link = Named & { register_asset_id: string | null };

const refOf = (kind: AssetKind, key: string) => {
  const r = registerRef(kind, key);
  return `${r.kind}|${r.key}`;
};

/** The name to show for a Threat Watch asset, or null to keep its own (a service's says which port). */
export type RegisterNames = (kind: AssetKind, key: string) => string | null;

async function readRegister(supabase: SupabaseClient, ownerId: string): Promise<Map<string, RegisterRow>> {
  const read = await readAllRows<RegisterRow>(() => supabase.from("assets").select("id, kind, asset_key, label, display_name").eq("owner", ownerId));
  if (!read.ok) throw new Error(`Could not read the asset register: ${read.error.message}`);
  return new Map(read.rows.map((r) => [`${r.kind}|${r.asset_key}`, r]));
}

/** The register, with an entry for each of these that has none when `create`. */
async function registerFor(supabase: SupabaseClient, ownerId: string, rows: readonly Named[], create: boolean): Promise<Map<string, RegisterRow>> {
  const register = await readRegister(supabase, ownerId);
  const missing = create ? rows.filter((r) => !register.has(refOf(r.kind, r.asset_key))) : [];
  if (missing.length === 0) return register;
  const added = await registerAssets(supabase, ownerId, missing);
  if (!added.ok) throw new Error(`Could not add to the asset register: ${added.error}`);
  return readRegister(supabase, ownerId);
}

/** Threat Watch's stored assets with kind, key and name from the register, and the names for what this run sees. */
export async function storedFromRegister(supabase: SupabaseClient, ownerId: string, stored: StoredAsset[], opts: { create: boolean }): Promise<{ stored: StoredAsset[]; names: RegisterNames }> {
  const register = await registerFor(supabase, ownerId, stored, opts.create);
  const names: RegisterNames = (kind, key) => {
    const r = kind === "service" ? undefined : register.get(refOf(kind, key));
    if (!r) return null;
    if (!r.display_name) return r.label;
    // A website keeps its address beside the customer's name: alerts and tickets go by it.
    return clipLabel(kind === "web_host" ? `${r.display_name} (${r.asset_key})` : r.display_name);
  };
  return { stored: stored.map((s) => ({ ...s, asset_key: s.kind === "service" ? s.asset_key : register.get(refOf(s.kind, s.asset_key))?.asset_key ?? s.asset_key })), names };
}

/** Points every threat_assets row at its register asset. Writes only the ones that change. */
export async function linkToRegister(supabase: SupabaseClient, ownerId: string, opts: { create: boolean }): Promise<{ ok: true; linked: number } | { ok: false; error: string }> {
  try {
    const read = await readAllRows<Link>(() => supabase.from("threat_assets").select("id, kind, asset_key, label, register_asset_id").eq("owner", ownerId));
    if (!read.ok) return { ok: false, error: read.error.message };
    if (read.rows.length === 0) return { ok: true, linked: 0 };
    const register = await registerFor(supabase, ownerId, read.rows, opts.create);
    const changes = new Map<string, string[]>();
    let linked = 0;
    for (const row of read.rows) {
      const target = register.get(refOf(row.kind, row.asset_key));
      if (!target || target.id === row.register_asset_id) continue;
      changes.set(target.id, [...(changes.get(target.id) ?? []), row.id]);
      linked++;
    }
    for (const [register_asset_id, ids] of changes) {
      for (const part of chunk(ids)) {
        const { error } = await supabase.from("threat_assets").update({ register_asset_id }).eq("owner", ownerId).in("id", part);
        if (error) return { ok: false, error: error.message };
      }
    }
    return { ok: true, linked };
  } catch (err) {
    return { ok: false, error: (err as Error).message };
  }
}
