// Criticality, environment and tags for what Threat Watch watches
// (docs/THREAT-WATCH.md §3.8; docs/ASSET-REGISTER.md §6.4). They live on the
// asset register (assets, migration 095), whether or not its page is switched
// on, so there is one answer per asset everywhere. A service has no entry of
// its own: its details are its website's.
import type { SupabaseClient } from "@supabase/supabase-js";
import { z } from "zod";
import { canEditField, canViewKind, type RegisterRole } from "../assetRegister/access";
import { clipLabel } from "../assetRegister/keys";
import { editAsset } from "../assetRegister/service";
import { isMissingSchemaError } from "../dbErrors";
import { CRITICALITIES, ENVIRONMENTS } from "../targetCriticality";
import { registerRef } from "./priorityWrite";
import type { AssetKind } from "./reasons";

export const contextEditSchema = z
  .object({ criticality: z.enum(CRITICALITIES).optional(), environment: z.enum(ENVIRONMENTS).nullable().optional() })
  .strict()
  .refine((v) => v.criticality !== undefined || v.environment !== undefined, { message: "Send criticality or environment." });
export type ContextEdit = z.output<typeof contextEditSchema>;

export type ThreatAsset = { id: string; kind: AssetKind; asset_key: string; label: string };
export type RegisterAsset = { id: string; kind: AssetKind };
export type ContextFailure = { ok: false; status: number; error: string };

const NOT_READY = "Asset details aren't available on this server yet.";
const failure = (error: { message: string; code?: string }): ContextFailure =>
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

export async function editContext(
  supabase: SupabaseClient,
  args: { ownerId: string; actorId: string; role: RegisterRole; assetId: string; edit: ContextEdit; now?: Date }
): Promise<{ ok: true; changed: boolean } | ContextFailure> {
  const now = args.now ?? new Date();
  // Said before anything is looked up or created.
  if (!canEditField(args.role, "criticality")) return { ok: false, status: 403, error: "Only the account owner or a team admin can change this." };
  const { data, error } = await supabase.from("threat_assets").select("id, kind, asset_key, label").eq("id", args.assetId).eq("owner", args.ownerId).maybeSingle();
  if (error) return failure(error);
  if (!data) return { ok: false, status: 404, error: "Asset not found" };
  const asset = data as ThreatAsset;
  if (!canViewKind(args.role, asset.kind)) return { ok: false, status: 403, error: "Only the account owner can change a device's details." };
  const reg = await registerAssets(supabase, args.ownerId, [asset]);
  if (!reg.ok) return reg;
  const target = reg.byId.get(asset.id);
  if (!target) return { ok: false, status: 404, error: "Asset not found" };
  // Writes the register, its history, the audit log and the site list's copy,
  // then refreshes this asset's priorities (assetRegister/service.ts).
  const r = await editAsset(supabase, { ownerId: args.ownerId, actorId: args.actorId, id: target.id, role: args.role, edit: args.edit, now });
  if (!r.ok) return { ok: false, status: r.status, error: r.status >= 500 ? (r.cause?.message ?? r.error) : r.error };
  return { ok: true, changed: r.value.changed };
}
