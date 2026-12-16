// The account's tag vocabulary and which assets carry which tags
// (docs/ASSET-REGISTER.md §4.5, §5.2, §10.2, §11; migration 099). Threat Watch
// phase 7a is its first user; the register's own pages can use it as it is.
//
//   - the account owner and team admins create and delete tags;
//   - developers as well put them on assets and take them off;
//   - a device's tags are the account owner's to change, like the rest of its
//     register entry (§10.3).
// The limits (200 tags an account, 20 an asset) are enforced by the database.
import type { SupabaseClient } from "@supabase/supabase-js";
import { z } from "zod";
import { logAuditEvent } from "../audit";
import { isMissingSchemaError } from "../dbErrors";
import { canViewKind, type RegisterRole } from "./access";
import type { AssetKind } from "./keys";

export const MAX_TAGS_PER_ASSET = 20;
export const MAX_TAGS_PER_ACCOUNT = 200;
export const tagNameSchema = z.string().trim().min(1, "can't be empty").max(40, "must be 40 characters or fewer");

export type Tag = { id: string; name: string };
export type TagFailure = { ok: false; status: 403 | 404 | 409 | 500 | 503; error: string };

type DbError = { message: string; code?: string };
const NOT_READY = "Tags aren't available on this server yet.";
const failure = (error: DbError): TagFailure => (isMissingSchemaError(error) ? { ok: false, status: 503, error: NOT_READY } : { ok: false, status: 500, error: error.message });

export const canManageTags = (role: RegisterRole): boolean => role === "owner" || role === "admin";
export const canTagAssets = (role: RegisterRole): boolean => canManageTags(role) || role === "developer";

export async function listTags(sb: SupabaseClient, ownerId: string): Promise<{ ok: true; tags: Tag[] } | TagFailure> {
  const { data, error } = await sb.from("account_tags").select("id, name").eq("owner", ownerId).order("name", { ascending: true }).limit(MAX_TAGS_PER_ACCOUNT);
  if (error) return failure(error);
  return { ok: true, tags: (data ?? []) as Tag[] };
}

export async function createTag(sb: SupabaseClient, args: { ownerId: string; actorId: string; role: RegisterRole; name: string }): Promise<{ ok: true; tag: Tag } | TagFailure> {
  if (!canManageTags(args.role)) return { ok: false, status: 403, error: "Only the account owner or a team admin can create tags." };
  const { data, error } = await sb.from("account_tags").insert({ owner: args.ownerId, name: args.name, created_by: args.actorId }).select("id, name").maybeSingle();
  if (error) {
    if (error.code === "23505") return { ok: false, status: 409, error: `There's already a tag called ${args.name}.` };
    if (error.message.includes("account_tags_limit")) return { ok: false, status: 409, error: `An account can have at most ${MAX_TAGS_PER_ACCOUNT} tags. Delete one you don't use first.` };
    return failure(error);
  }
  const tag = data as Tag;
  await logAuditEvent(sb, { actorId: args.actorId, ownerId: args.ownerId, action: "asset_tag.created", resourceType: "asset_tag", resourceId: tag.id, metadata: { name: tag.name } });
  return { ok: true, tag };
}

/** Deletes the tag everywhere it is used. */
export async function deleteTag(sb: SupabaseClient, args: { ownerId: string; actorId: string; role: RegisterRole; tagId: string }): Promise<{ ok: true } | TagFailure> {
  if (!canManageTags(args.role)) return { ok: false, status: 403, error: "Only the account owner or a team admin can delete tags." };
  const { data, error } = await sb.from("account_tags").delete().eq("owner", args.ownerId).eq("id", args.tagId).select("id, name");
  if (error) return failure(error);
  const gone = ((data ?? []) as Tag[])[0];
  if (!gone) return { ok: false, status: 404, error: "Tag not found" };
  await logAuditEvent(sb, { actorId: args.actorId, ownerId: args.ownerId, action: "asset_tag.deleted", resourceType: "asset_tag", resourceId: gone.id, metadata: { name: gone.name } });
  return { ok: true };
}

export async function findTag(sb: SupabaseClient, ownerId: string, tagId: string): Promise<{ ok: true; tag: Tag } | TagFailure> {
  const { data, error } = await sb.from("account_tags").select("id, name").eq("owner", ownerId).eq("id", tagId).maybeSingle();
  if (error) return failure(error);
  return data ? { ok: true, tag: data as Tag } : { ok: false, status: 404, error: "Tag not found" };
}

/** Put a tag on one asset, or take it off. `changed` is false when it was already so: nothing is logged then. */
export async function setAssetTag(
  sb: SupabaseClient,
  args: { ownerId: string; actorId: string; role: RegisterRole; asset: { id: string; kind: AssetKind }; tag: Tag; on: boolean; now?: Date }
): Promise<{ ok: true; changed: boolean } | TagFailure> {
  if (!canTagAssets(args.role)) return { ok: false, status: 403, error: "Your team role can't change tags." };
  if (!canViewKind(args.role, args.asset.kind)) return { ok: false, status: 403, error: "Only the account owner can change a device's tags." };
  const at = (args.now ?? new Date()).toISOString();
  const { data, error } = args.on
    ? await sb
        .from("asset_tags")
        .upsert({ asset_id: args.asset.id, tag_id: args.tag.id, owner: args.ownerId, tagged_by: args.actorId, tagged_at: at }, { onConflict: "asset_id,tag_id", ignoreDuplicates: true })
        .select("asset_id")
    : await sb.from("asset_tags").delete().eq("owner", args.ownerId).eq("asset_id", args.asset.id).eq("tag_id", args.tag.id).select("asset_id");
  if (error) {
    if (error.message.includes("asset_tags_limit")) return { ok: false, status: 409, error: `An asset can have at most ${MAX_TAGS_PER_ASSET} tags.` };
    // The tag or the asset was deleted meanwhile.
    if (error.code === "23503") return { ok: false, status: 404, error: "That tag or asset no longer exists." };
    return failure(error);
  }
  if (((data ?? []) as unknown[]).length === 0) return { ok: true, changed: false };

  const { error: eventError } = await sb.from("asset_events").insert({
    asset_id: args.asset.id,
    owner: args.ownerId,
    at,
    kind: args.on ? "tagged" : "untagged",
    from_value: args.on ? null : args.tag.name,
    to_value: args.on ? args.tag.name : null,
    actor: args.actorId,
    detail: { tag_id: args.tag.id },
  });
  if (eventError) console.error(`[assetRegister] tag changed but its history could not be written: ${eventError.message}`);
  await logAuditEvent(sb, {
    actorId: args.actorId,
    ownerId: args.ownerId,
    action: args.on ? "asset.tagged" : "asset.untagged",
    resourceType: "asset",
    resourceId: args.asset.id,
    metadata: { tag_id: args.tag.id, tag: args.tag.name },
  });
  return { ok: true, changed: true };
}
