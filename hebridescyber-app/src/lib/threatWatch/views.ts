// Saved views of the exposures list (docs/THREAT-WATCH.md §3.8, §4.5;
// migration 101's saved_views, scope threat_exposures).
//
//   - Anyone on the account can save views for themselves: a view only
//     remembers filters, and shows its reader nothing new.
//   - Sharing one with the team needs someone who can act on the account. A
//     shared view is edited by its creator, the account owner or a team admin.
//   - Someone else's personal view is not found, whoever asks.
//   - One default per person, and it's one of their own.
// Filters are checked on the way in and again on the way out: a view that no
// longer parses is returned as broken, never with a filter quietly dropped,
// because that would show more than its name says.
import type { SupabaseClient } from "@supabase/supabase-js";
import { z } from "zod";
import { logAuditEvent } from "../audit";
import { isMissingSchemaError } from "../dbErrors";
import { roleCanAct } from "../teamAccess";
import { EXPOSURE_COLUMNS_ALL, EXPOSURE_GROUPS, EXPOSURE_SORTS, exposureFilterSchema, parseFilters, type ViewSpec } from "./filters";

export const VIEW_SCOPE = "threat_exposures";
export const MAX_VIEWS_PER_PERSON = 50;
/** The column's check is 4,096 bytes of jsonb text, which Postgres spaces out more than JSON.stringify does. */
const MAX_FILTER_BYTES = 3500;

const fields = {
  name: z.string().trim().min(1, "give the view a name").max(80, "must be 80 characters or fewer"),
  shared: z.boolean(),
  is_default: z.boolean(),
  filters: exposureFilterSchema.refine((f) => new TextEncoder().encode(JSON.stringify(f)).length <= MAX_FILTER_BYTES, "too many values to save"),
  sort: z.enum(EXPOSURE_SORTS),
  group: z.enum(EXPOSURE_GROUPS).nullable(),
  columns: z
    .array(z.enum(EXPOSURE_COLUMNS_ALL))
    .min(1)
    .max(EXPOSURE_COLUMNS_ALL.length)
    .transform((v) => [...new Set(v)]),
};
export const viewCreateSchema = z.object({ ...fields, shared: fields.shared.default(false), is_default: fields.is_default.default(false) }).strict();
export const viewUpdateSchema = z
  .object(fields)
  .partial()
  .strict()
  .refine((v) => Object.keys(v).length > 0, { message: "Send something to change." });
export type ViewCreate = z.output<typeof viewCreateSchema>;
export type ViewUpdate = z.output<typeof viewUpdateSchema>;

export type SavedView = ViewSpec & {
  id: string;
  name: string;
  shared: boolean;
  isDefault: boolean;
  mine: boolean;
  canEdit: boolean;
  /** Why it can't be used, when its filters no longer make sense. */
  broken: string | null;
  updatedAt: string;
};

type Row = { id: string; owner: string; created_by: string | null; name: string; shared: boolean; is_default: boolean; filters: unknown; sort: string; group_by: string | null; columns: string[]; updated_at: string };
const COLUMNS = "id, owner, created_by, name, shared, is_default, filters, sort, group_by, columns, updated_at";

export type ViewFailure = { ok: false; status: 400 | 403 | 404 | 409 | 500 | 503; error: string };
/** Who is asking, on which account. */
export type ViewScope = { ownerId: string; callerId: string; role: string };

const failure = (error: { message: string; code?: string }): ViewFailure => {
  if (isMissingSchemaError(error)) return { ok: false, status: 503, error: "Saved views aren't available on this server yet." };
  if (error.code === "23505") return { ok: false, status: 409, error: "You already have a view with that name." };
  return { ok: false, status: 500, error: error.message };
};
const NOT_FOUND: ViewFailure = { ok: false, status: 404, error: "View not found" };
const CANT_SHARE: ViewFailure = { ok: false, status: 403, error: "Your team role can save views for yourself, but not share them." };

const mayEdit = (row: Pick<Row, "created_by" | "shared">, s: ViewScope): boolean => row.created_by === s.callerId || (row.shared && (s.role === "owner" || s.role === "admin"));

function toView(row: Row, s: ViewScope): SavedView {
  const parsed = parseFilters(row.filters);
  const sort = EXPOSURE_SORTS.find((x) => x === row.sort);
  const group = row.group_by === null ? null : EXPOSURE_GROUPS.find((x) => x === row.group_by);
  const broken = !parsed.ok ? parsed.error : sort && group !== undefined ? null : "Its sorting or grouping no longer exists.";
  return {
    id: row.id,
    name: row.name,
    shared: row.shared,
    isDefault: row.is_default && row.created_by === s.callerId,
    mine: row.created_by === s.callerId,
    canEdit: mayEdit(row, s),
    broken,
    filters: parsed.ok ? parsed.filters : {},
    sort: sort ?? "priority",
    group: group ?? null,
    columns: EXPOSURE_COLUMNS_ALL.filter((c) => row.columns.includes(c)),
    updatedAt: row.updated_at,
  };
}

/** The caller's own views and the team's shared ones, by name. */
export async function listViews(supabase: SupabaseClient, s: ViewScope): Promise<{ ok: true; views: SavedView[] } | ViewFailure> {
  const { data, error } = await supabase
    .from("saved_views")
    .select(COLUMNS)
    .eq("owner", s.ownerId)
    .eq("scope", VIEW_SCOPE)
    .or(`shared.is.true,created_by.eq.${s.callerId}`)
    .order("name", { ascending: true })
    .limit(500);
  if (error) return failure(error);
  return { ok: true, views: ((data ?? []) as Row[]).map((r) => toView(r, s)) };
}

/** One view the caller may see. Someone else's personal view is not found. */
async function readView(supabase: SupabaseClient, s: ViewScope, id: string): Promise<{ ok: true; row: Row } | ViewFailure> {
  const { data, error } = await supabase.from("saved_views").select(COLUMNS).eq("id", id).eq("owner", s.ownerId).eq("scope", VIEW_SCOPE).maybeSingle();
  if (error) return failure(error);
  const row = data as Row | null;
  return row && (row.shared || row.created_by === s.callerId) ? { ok: true, row } : NOT_FOUND;
}

/**
 * One view the caller may use: their own or a shared one on the account.
 * Reports read through this (threatReport.ts), so a report never shows rows
 * from a view its reader couldn't open.
 */
export async function getView(supabase: SupabaseClient, s: ViewScope, id: string): Promise<{ ok: true; view: SavedView } | ViewFailure> {
  const r = await readView(supabase, s, id);
  return r.ok ? { ok: true, view: toView(r.row, s) } : r;
}

const audit = (supabase: SupabaseClient, s: ViewScope, action: string, row: Pick<Row, "id" | "name" | "shared">) =>
  logAuditEvent(supabase, { actorId: s.callerId, ownerId: s.ownerId, action, resourceType: "threat_view", resourceId: row.id, metadata: { name: row.name, shared: row.shared } });

/** One default each: the old one goes first, so the unique index never refuses the new one. */
async function setDefault(supabase: SupabaseClient, s: ViewScope, id: string): Promise<{ ok: true; row: Row } | ViewFailure> {
  const cleared = await supabase.from("saved_views").update({ is_default: false }).eq("owner", s.ownerId).eq("scope", VIEW_SCOPE).eq("created_by", s.callerId).eq("is_default", true);
  if (cleared.error) return failure(cleared.error);
  const { data, error } = await supabase.from("saved_views").update({ is_default: true }).eq("id", id).eq("owner", s.ownerId).eq("created_by", s.callerId).select(COLUMNS).maybeSingle();
  if (error) return failure(error);
  return data ? { ok: true, row: data as Row } : NOT_FOUND;
}

export async function createView(supabase: SupabaseClient, s: ViewScope, v: ViewCreate): Promise<{ ok: true; view: SavedView } | ViewFailure> {
  if (v.shared && !roleCanAct(s.role)) return CANT_SHARE;
  const mine = await supabase.from("saved_views").select("id").eq("owner", s.ownerId).eq("scope", VIEW_SCOPE).eq("created_by", s.callerId).limit(MAX_VIEWS_PER_PERSON);
  if (mine.error) return failure(mine.error);
  if (((mine.data ?? []) as unknown[]).length >= MAX_VIEWS_PER_PERSON) return { ok: false, status: 409, error: `You can keep ${MAX_VIEWS_PER_PERSON} views. Delete one first.` };
  // Saved without the default flag first, so a refused name never costs them the default they had.
  const { data, error } = await supabase
    .from("saved_views")
    .insert({ owner: s.ownerId, created_by: s.callerId, scope: VIEW_SCOPE, name: v.name, shared: v.shared, is_default: false, filters: v.filters, sort: v.sort, group_by: v.group, columns: v.columns })
    .select(COLUMNS)
    .maybeSingle();
  if (error) return failure(error);
  let row = data as Row;
  await audit(supabase, s, "threat_view.created", row);
  if (v.is_default) {
    const set = await setDefault(supabase, s, row.id);
    if (!set.ok) return set;
    row = set.row;
  }
  return { ok: true, view: toView(row, s) };
}

export async function updateView(supabase: SupabaseClient, s: ViewScope, id: string, u: ViewUpdate, now: Date = new Date()): Promise<{ ok: true; view: SavedView } | ViewFailure> {
  const read = await readView(supabase, s, id);
  if (!read.ok) return read;
  const { row } = read;
  if (!mayEdit(row, s)) return { ok: false, status: 403, error: "Only the person who made this view, the account owner or a team admin can change it." };
  if (u.shared && !row.shared && !roleCanAct(s.role)) return CANT_SHARE;
  // A personal view is only ever its maker's: nobody else could see it again.
  if (u.shared === false && row.created_by !== s.callerId) return { ok: false, status: 409, error: "Only the person who made this view can stop sharing it. You can delete it." };
  if (u.is_default !== undefined && row.created_by !== s.callerId) return { ok: false, status: 409, error: "Your default has to be a view of your own. Save a copy of this one first." };

  const patch: Record<string, unknown> = { updated_at: now.toISOString() };
  if (u.name !== undefined) patch.name = u.name;
  if (u.shared !== undefined) patch.shared = u.shared;
  if (u.filters !== undefined) patch.filters = u.filters;
  if (u.sort !== undefined) patch.sort = u.sort;
  if (u.group !== undefined) patch.group_by = u.group;
  if (u.columns !== undefined) patch.columns = u.columns;
  if (u.is_default === false) patch.is_default = false;
  const { data, error } = await supabase.from("saved_views").update(patch).eq("id", row.id).eq("owner", s.ownerId).select(COLUMNS).maybeSingle();
  if (error) return failure(error);
  if (!data) return NOT_FOUND;
  let next = data as Row;
  await audit(supabase, s, "threat_view.updated", next);
  if (u.is_default) {
    const set = await setDefault(supabase, s, row.id);
    if (!set.ok) return set;
    next = set.row;
  }
  return { ok: true, view: toView(next, s) };
}

export async function deleteView(supabase: SupabaseClient, s: ViewScope, id: string): Promise<{ ok: true } | ViewFailure> {
  const read = await readView(supabase, s, id);
  if (!read.ok) return read;
  if (!mayEdit(read.row, s)) return { ok: false, status: 403, error: "Only the person who made this view, the account owner or a team admin can delete it." };
  const { error } = await supabase.from("saved_views").delete().eq("id", id).eq("owner", s.ownerId);
  if (error) return failure(error);
  await audit(supabase, s, "threat_view.deleted", read.row);
  return { ok: true };
}
