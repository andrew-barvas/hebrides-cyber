// Saved views of a list: a person's filters, kept under a name (migration
// 101's saved_views). Shared by the exposures list (threatWatch/views.ts), the
// findings list (findingViews.ts) and the asset register
// (assetRegister/views.ts), so the rules can't drift apart.
//
//   - Anyone on the account can save views for themselves: a view only
//     remembers filters, and shows its reader nothing new.
//   - Sharing one with the team needs someone who can act on the account. A
//     shared view is edited by its creator, the account owner or a team admin.
//   - Someone else's personal view is not found, whoever asks.
//   - One default per person and list, and it's one of their own.
// A view whose filters no longer parse is returned as broken, never with a
// filter quietly dropped, because that would show more than its name says.
import type { SupabaseClient } from "@supabase/supabase-js";
import { z } from "zod";
import { logAuditEvent } from "./audit";
import { isMissingSchemaError } from "./dbErrors";
import { roleCanAct } from "./teamAccess";

export const MAX_VIEWS_PER_PERSON = 50;
/** The column's check is 4,096 bytes of jsonb text, which Postgres spaces out more than JSON.stringify does. */
export const MAX_FILTER_BYTES = 3500;
export const fitsFilters = (f: unknown): boolean => new TextEncoder().encode(JSON.stringify(f)).length <= MAX_FILTER_BYTES;

/** The fields every kind of view has. */
export const viewSettings = {
  name: z.string().trim().min(1, "give the view a name").max(80, "must be 80 characters or fewer"),
  shared: z.boolean(),
  is_default: z.boolean(),
};

export type ViewFailure = { ok: false; status: 400 | 403 | 404 | 409 | 500 | 503; error: string };
/** Who is asking, on which account. */
export type ViewScope = { ownerId: string; callerId: string; role: string };

/** Written out in full, so auditCatalogue.test.ts can hold the catalogue to them. */
const ACTIONS = {
  threat_view: { created: "threat_view.created", updated: "threat_view.updated", deleted: "threat_view.deleted" },
  finding_view: { created: "finding_view.created", updated: "finding_view.updated", deleted: "finding_view.deleted" },
  asset_view: { created: "asset_view.created", updated: "asset_view.updated", deleted: "asset_view.deleted" },
};

/** What each kind of view remembers, and how it is checked on the way out. */
export type ViewKind<Spec> = {
  /** saved_views.scope. */
  scope: "threat_exposures" | "findings" | "assets";
  /** Audit resource type, and the key to its actions below. */
  resource: "threat_view" | "finding_view" | "asset_view";
  /** The saved columns for a (possibly partial) set of values. */
  toColumns: (v: Partial<Spec>) => Record<string, unknown>;
  /** What the row holds, or why it can't be used any more. */
  fromRow: (row: ViewRow) => { spec: Spec; broken: string | null };
};
export type ViewSettings = { name: string; shared: boolean; is_default: boolean };
export type SavedViewBase = {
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
export type ViewRow = { id: string; owner: string; created_by: string | null; name: string; shared: boolean; is_default: boolean; filters: unknown; sort: string; group_by: string | null; columns: string[]; updated_at: string };
type Row = ViewRow;
const COLUMNS = "id, owner, created_by, name, shared, is_default, filters, sort, group_by, columns, updated_at";


const failure = (error: { message: string; code?: string }): ViewFailure => {
  if (isMissingSchemaError(error)) return { ok: false, status: 503, error: "Saved views aren't available on this server yet." };
  if (error.code === "23505") return { ok: false, status: 409, error: "You already have a view with that name." };
  return { ok: false, status: 500, error: error.message };
};
const NOT_FOUND: ViewFailure = { ok: false, status: 404, error: "View not found" };
const CANT_SHARE: ViewFailure = { ok: false, status: 403, error: "Your team role can save views for yourself, but not share them." };

const mayEdit = (row: Pick<Row, "created_by" | "shared">, s: ViewScope): boolean => row.created_by === s.callerId || (row.shared && (s.role === "owner" || s.role === "admin"));

export function viewStore<Spec extends object>(kind: ViewKind<Spec>) {
  type View = SavedViewBase & Spec;
  function toView(row: Row, s: ViewScope): View {
    const { spec, broken } = kind.fromRow(row);
    return {
      ...spec,
      id: row.id,
      name: row.name,
      shared: row.shared,
      isDefault: row.is_default && row.created_by === s.callerId,
      mine: row.created_by === s.callerId,
      canEdit: mayEdit(row, s),
      broken,
      updatedAt: row.updated_at,
    };
  }

  /** The caller's own views and the team's shared ones, by name. */
  async function listViews(supabase: SupabaseClient, s: ViewScope): Promise<{ ok: true; views: View[] } | ViewFailure> {
    const { data, error } = await supabase
      .from("saved_views")
      .select(COLUMNS)
      .eq("owner", s.ownerId)
      .eq("scope", kind.scope)
      .or(`shared.is.true,created_by.eq.${s.callerId}`)
      .order("name", { ascending: true })
      .limit(500);
    if (error) return failure(error);
    return { ok: true, views: ((data ?? []) as Row[]).map((r) => toView(r, s)) };
  }

  /** One view the caller may see. Someone else's personal view is not found. */
  async function readView(supabase: SupabaseClient, s: ViewScope, id: string): Promise<{ ok: true; row: Row } | ViewFailure> {
    const { data, error } = await supabase.from("saved_views").select(COLUMNS).eq("id", id).eq("owner", s.ownerId).eq("scope", kind.scope).maybeSingle();
    if (error) return failure(error);
    const row = data as Row | null;
    return row && (row.shared || row.created_by === s.callerId) ? { ok: true, row } : NOT_FOUND;
  }

  /**
   * One view the caller may use: their own or a shared one on the account.
   * Reports read through this (threatReport.ts), so a report never shows rows
   * from a view its reader couldn't open.
   */
  async function getView(supabase: SupabaseClient, s: ViewScope, id: string): Promise<{ ok: true; view: View } | ViewFailure> {
    const r = await readView(supabase, s, id);
    return r.ok ? { ok: true, view: toView(r.row, s) } : r;
  }

  const audit = (supabase: SupabaseClient, s: ViewScope, action: string, row: Pick<Row, "id" | "name" | "shared">) =>
    logAuditEvent(supabase, { actorId: s.callerId, ownerId: s.ownerId, action, resourceType: kind.resource, resourceId: row.id, metadata: { name: row.name, shared: row.shared } });

  /** One default each: the old one goes first, so the unique index never refuses the new one. */
  async function setDefault(supabase: SupabaseClient, s: ViewScope, id: string): Promise<{ ok: true; row: Row } | ViewFailure> {
    const cleared = await supabase.from("saved_views").update({ is_default: false }).eq("owner", s.ownerId).eq("scope", kind.scope).eq("created_by", s.callerId).eq("is_default", true);
    if (cleared.error) return failure(cleared.error);
    const { data, error } = await supabase.from("saved_views").update({ is_default: true }).eq("id", id).eq("owner", s.ownerId).eq("created_by", s.callerId).select(COLUMNS).maybeSingle();
    if (error) return failure(error);
    return data ? { ok: true, row: data as Row } : NOT_FOUND;
  }

  async function createView(supabase: SupabaseClient, s: ViewScope, v: ViewSettings & Spec): Promise<{ ok: true; view: View } | ViewFailure> {
    if (v.shared && !roleCanAct(s.role)) return CANT_SHARE;
    const mine = await supabase.from("saved_views").select("id").eq("owner", s.ownerId).eq("scope", kind.scope).eq("created_by", s.callerId).limit(MAX_VIEWS_PER_PERSON);
    if (mine.error) return failure(mine.error);
    if (((mine.data ?? []) as unknown[]).length >= MAX_VIEWS_PER_PERSON) return { ok: false, status: 409, error: `You can keep ${MAX_VIEWS_PER_PERSON} views. Delete one first.` };
    // Saved without the default flag first, so a refused name never costs them the default they had.
    const { data, error } = await supabase
      .from("saved_views")
      .insert({ owner: s.ownerId, created_by: s.callerId, scope: kind.scope, name: v.name, shared: v.shared, is_default: false, ...kind.toColumns(v) })
      .select(COLUMNS)
      .maybeSingle();
    if (error) return failure(error);
    let row = data as Row;
    await audit(supabase, s, ACTIONS[kind.resource].created, row);
    if (v.is_default) {
      const set = await setDefault(supabase, s, row.id);
      if (!set.ok) return set;
      row = set.row;
    }
    return { ok: true, view: toView(row, s) };
  }

  async function updateView(supabase: SupabaseClient, s: ViewScope, id: string, u: Partial<ViewSettings & Spec>, now: Date = new Date()): Promise<{ ok: true; view: View } | ViewFailure> {
    const read = await readView(supabase, s, id);
    if (!read.ok) return read;
    const { row } = read;
    if (!mayEdit(row, s)) return { ok: false, status: 403, error: "Only the person who made this view, the account owner or a team admin can change it." };
    if (u.shared && !row.shared && !roleCanAct(s.role)) return CANT_SHARE;
    // A personal view is only ever its maker's: nobody else could see it again.
    if (u.shared === false && row.created_by !== s.callerId) return { ok: false, status: 409, error: "Only the person who made this view can stop sharing it. You can delete it." };
    if (u.is_default !== undefined && row.created_by !== s.callerId) return { ok: false, status: 409, error: "Your default has to be a view of your own. Save a copy of this one first." };

    const patch: Record<string, unknown> = { updated_at: now.toISOString(), ...kind.toColumns(u) };
    if (u.name !== undefined) patch.name = u.name;
    if (u.shared !== undefined) patch.shared = u.shared;
    if (u.is_default === false) patch.is_default = false;
    const { data, error } = await supabase.from("saved_views").update(patch).eq("id", row.id).eq("owner", s.ownerId).select(COLUMNS).maybeSingle();
    if (error) return failure(error);
    if (!data) return NOT_FOUND;
    let next = data as Row;
    await audit(supabase, s, ACTIONS[kind.resource].updated, next);
    if (u.is_default) {
      const set = await setDefault(supabase, s, row.id);
      if (!set.ok) return set;
      next = set.row;
    }
    return { ok: true, view: toView(next, s) };
  }

  async function deleteView(supabase: SupabaseClient, s: ViewScope, id: string): Promise<{ ok: true } | ViewFailure> {
    const read = await readView(supabase, s, id);
    if (!read.ok) return read;
    if (!mayEdit(read.row, s)) return { ok: false, status: 403, error: "Only the person who made this view, the account owner or a team admin can delete it." };
    const { error } = await supabase.from("saved_views").delete().eq("id", id).eq("owner", s.ownerId);
    if (error) return failure(error);
    await audit(supabase, s, ACTIONS[kind.resource].deleted, read.row);
    return { ok: true };
  }

  return { listViews, getView, createView, updateView, deleteView };
}
