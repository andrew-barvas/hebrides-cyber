// The register entry behind each Threat Watch asset. On its own so the engine's
// scheduled jobs can use it without loading the code that edits one.
import type { SupabaseClient } from "@supabase/supabase-js";
import { clipLabel } from "../assetRegister/keys";
import { isMissingSchemaError } from "../dbErrors";
import { registerRef } from "./priorityWrite";
import type { AssetKind } from "./reasons";

export type ThreatAsset = { id: string; kind: AssetKind; asset_key: string; label: string };
export type RegisterAsset = { id: string; kind: AssetKind };
export type ContextFailure = { ok: false; status: number; error: string };

const NOT_READY = "Asset details aren't available on this server yet.";
export const failure = (error: { message: string; code?: string }): ContextFailure =>
  isMissingSchemaError(error) ? { ok: false, status: 503, error: NOT_READY } : { ok: false, status: 500, error: error.message };

const IN_CHUNK = 100;

/**
 * The register entry for each of these, by threat_assets id. One that isn't
 * there yet (a host the daily reconcile hasn't reached) is created, and the
 * reconcile adopts it by its key.
 */
export async function registerAssets(supabase: SupabaseClient, ownerId: string, assets: readonly ThreatAsset[]): Promise<{ ok: true; byId: Map<string, RegisterAsset> } | ContextFailure> {
  const refOf = (a: ThreatAsset) => {
    const r = registerRef(a.kind, a.asset_key);
    return `${r.kind}|${r.key}`;
  };
  const wanted = new Map<string, { kind: AssetKind; asset_key: string; label: string }>();
  for (const a of assets) {
    const r = registerRef(a.kind, a.asset_key);
    if (!wanted.has(refOf(a))) wanted.set(refOf(a), { kind: r.kind, asset_key: r.key, label: clipLabel(a.kind === "service" ? r.key : a.label) });
  }
  const found = new Map<string, RegisterAsset>();
  const read = async (keys: string[]): Promise<ContextFailure | null> => {
    for (let i = 0; i < keys.length; i += IN_CHUNK) {
      const { data, error } = await supabase.from("assets").select("id, kind, asset_key").eq("owner", ownerId).in("asset_key", keys.slice(i, i + IN_CHUNK));
      if (error) return failure(error);
      for (const r of (data ?? []) as Array<RegisterAsset & { asset_key: string }>) found.set(`${r.kind}|${r.asset_key}`, { id: r.id, kind: r.kind });
    }
    return null;
  };
  const firstError = await read([...new Set([...wanted.values()].map((w) => w.asset_key))]);
  if (firstError) return firstError;
  const missing = [...wanted].filter(([ref]) => !found.has(ref)).map(([, w]) => w);
  if (missing.length > 0) {
    const { error } = await supabase.from("assets").upsert(
      missing.map((m) => ({ owner: ownerId, ...m })),
      { onConflict: "owner,kind,asset_key", ignoreDuplicates: true }
    );
    if (error) return failure(error);
    const again = await read(missing.map((m) => m.asset_key));
    if (again) return again;
  }
  const byId = new Map<string, RegisterAsset>();
  for (const a of assets) {
    const r = found.get(refOf(a));
    if (r) byId.set(a.id, r);
  }
  return { ok: true, byId };
}
