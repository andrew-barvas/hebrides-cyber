// Criticality, environment and tags for what Threat Watch watches
// (docs/THREAT-WATCH.md §3.8; docs/ASSET-REGISTER.md §6.4). They live on the
// asset register (assets, migration 095), whether or not its page is switched
// on, so there is one answer per asset everywhere. A service has no entry of
// its own: its details are its website's.
import type { SupabaseClient } from "@supabase/supabase-js";
import { z } from "zod";
import { canEditField, canViewKind, type RegisterRole } from "../assetRegister/access";
import { editAsset } from "../assetRegister/service";
import { CRITICALITIES, ENVIRONMENTS } from "../targetCriticality";
import { failure, registerAssets, type ContextFailure, type ThreatAsset } from "./registerAssets";

export const contextEditSchema = z
  .object({ criticality: z.enum(CRITICALITIES).optional(), environment: z.enum(ENVIRONMENTS).nullable().optional() })
  .strict()
  .refine((v) => v.criticality !== undefined || v.environment !== undefined, { message: "Send criticality or environment." });
export type ContextEdit = z.output<typeof contextEditSchema>;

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
