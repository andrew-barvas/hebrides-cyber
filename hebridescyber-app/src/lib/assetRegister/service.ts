// The register's request-time reads and writes, shared by its API routes
// (docs/ASSET-REGISTER.md §8.1, §8.2, §11). Routes stay thin: authenticate,
// resolve the account and role, call these, answer.
import type { SupabaseClient } from "@supabase/supabase-js";
import { logAuditEvent } from "../audit";
import { isMissingSchemaError } from "../dbErrors";
import { followMark, monitoredHost, stopMonitoringFirst } from "../hostReview";
import { loadEstateMap, type EstateHost } from "../estateMap";
import { refreshForRegisterAsset } from "../threatWatch/assetRefresh";
import { threatWatchEnabled } from "../threatWatch/config";
import { canViewKind, editableFields, type AssetEditField, type RegisterRole } from "./access";
import { planAssetEdit, type AssetEdit, type EditableAsset } from "./edit";
import { cursorFilter, cursorFor, decodeCursor, effectiveStatuses, internetFacingFilter, likePrefix, PAGE_SIZE, quoteValue, sortOrder, type RegisterQuery } from "./filters";
import { effectiveInternetFacing, type EffectiveInternetFacing } from "./internetFacing";
import type { AssetKind } from "./keys";
import { loadLastTests, type LastTest } from "./lastTests";
import { isOffLimits, ownershipState, type KnownSites, type OwnershipMark, type OwnershipState } from "./ownershipState";
import { loadKnownSites } from "./ownershipStore";
import { mirrorTargetContext } from "./store";
import type { AssetStatus, ExistingSource, SourceKind, StatusReason } from "./sync";

type DbError = { code?: string; message?: string } | null;
export type ServiceResult<T> = { ok: true; value: T } | { ok: false; status: number; error: string; cause?: DbError };

const LIST_COLUMNS =
  "id, kind, asset_key, label, display_name, criticality, environment, internet_facing_derived, internet_facing_derived_at, internet_facing_manual, ownership_mark, status, status_reason, reappeared_at, responsible_user, responsible_name, first_seen_at, last_seen_at, context_updated_at";
const DETAIL_COLUMNS = `${LIST_COLUMNS}, internet_facing_note, notes, retired_at, retired_by, status_changed_at, created_at, updated_at, context_updated_by, ownership_set_at, ownership_set_by`;

export type AssetListRow = {
  id: string;
  kind: AssetKind;
  asset_key: string;
  label: string;
  display_name: string | null;
  criticality: "low" | "normal" | "high";
  environment: "production" | "staging" | "development" | "test" | null;
  internet_facing_derived: boolean | null;
  internet_facing_derived_at: string | null;
  internet_facing_manual: boolean | null;
  ownership_mark: OwnershipMark | null;
  status: AssetStatus;
  status_reason: StatusReason | null;
  reappeared_at: string | null;
  responsible_user: string | null;
  responsible_name: string | null;
  first_seen_at: string | null;
  last_seen_at: string | null;
  context_updated_at: string | null;
};

export type TeamPerson = { id: string; email: string | null; role: string };

/** The account holder and their team: who may be responsible for an asset (§4.1). */
export async function loadTeamPeople(sb: SupabaseClient, ownerId: string): Promise<TeamPerson[] | null> {
  const { data: team, error: teamError } = await sb.from("teams").select("id").eq("owner_id", ownerId).maybeSingle();
  if (teamError) return null;
  const members: Array<{ user_id: string; role: string }> = [];
  if (team) {
    const { data, error } = await sb.from("team_members").select("user_id, role").eq("team_id", (team as { id: string }).id);
    if (error) return null;
    members.push(...((data ?? []) as Array<{ user_id: string; role: string }>));
  }
  const ids = [ownerId, ...members.map((m) => m.user_id).filter((id) => id !== ownerId)];
  const { data: users, error } = await sb.from("users").select("id, email").in("id", ids);
  if (error) return null;
  const emailOf = new Map(((users ?? []) as Array<{ id: string; email: string | null }>).map((u) => [u.id, u.email ?? null]));
  return ids.map((id) => ({ id, email: emailOf.get(id) ?? null, role: id === ownerId ? "owner" : members.find((m) => m.user_id === id)?.role ?? "member" }));
}

/** "Owner" as the UI shows it: a team member's email, "Former team member", the typed name, or null. */
export function responsibleLabel(row: Pick<AssetListRow, "responsible_user" | "responsible_name">, people: readonly TeamPerson[] | null): string | null {
  if (row.responsible_user) {
    if (!people) return "Team member";
    return people.find((p) => p.id === row.responsible_user)?.email ?? "Former team member";
  }
  return row.responsible_name;
}

/** A website's last penetration test with us. Null when there is none, and for anything but a website; "unread" when we couldn't tell. */
export type ListedTest = Pick<LastTest, "on" | "retestedOn"> | "unread" | null;
export type ListedAsset = AssetListRow & { seen_by: SourceKind[]; internet_facing: EffectiveInternetFacing; ownership: OwnershipState | null; responsible_label: string | null; last_test: ListedTest };
export type RegisterSummary = { byKind: Partial<Record<AssetKind, number>>; unknown: number; unassigned: number; noCriticality: number };
export type RegisterList = { assets: ListedAsset[]; nextCursor: string | null; summary: RegisterSummary | null; kinds: AssetKind[] };

/** Whose a website is. Null for anything that isn't one. */
const ownershipOf = (row: Pick<AssetListRow, "kind" | "asset_key" | "ownership_mark">, sites: KnownSites): OwnershipState | null =>
  row.kind === "web_host" ? ownershipState(row.asset_key, row.ownership_mark, sites) : null;

/** The ownership filter's conditions: the same rules as ownershipState(), over stored columns. */
export function ownershipConditions(state: OwnershipState, sites: KnownSites): { mark?: OwnershipMark | null; or?: string; in?: string[]; notIn?: string[] } {
  if (state === "third_party" || state === "excluded") return { mark: state };
  if (state === "confirmed") return { or: "ownership_mark.is.null,ownership_mark.eq.ours", in: [...sites.proved] };
  if (state === "undecided") return { mark: null, notIn: [...new Set([...sites.proved, ...sites.named])] };
  const named = [...sites.named];
  return { or: named.length ? `ownership_mark.eq.ours,and(ownership_mark.is.null,asset_key.in.(${named.map(quoteValue).join(",")}))` : "ownership_mark.eq.ours", notIn: [...sites.proved] };
}

/** One page of the register, filtered on indexed columns only (§13). */
export async function listAssets(
  sb: SupabaseClient,
  /** A pageSize is for the CSV export, which has no summary strip. */
  input: { ownerId: string; callerId: string; query: RegisterQuery; kinds: AssetKind[]; now: Date; pageSize?: number }
): Promise<ServiceResult<RegisterList>> {
  const { ownerId, query, now, pageSize = PAGE_SIZE } = input;
  const kinds = (query.kind ? input.kinds.filter((k) => query.kind!.includes(k)) : input.kinds).filter((k) => !query.ownership || k === "web_host");
  if (kinds.length === 0) return { ok: true, value: { assets: [], nextCursor: null, summary: null, kinds: input.kinds } };

  // Read beside the page, not after it: most pages have websites on them.
  const reading = kinds.includes("web_host") ? loadLastTests(sb, ownerId) : null;
  const known = await loadKnownSites(sb, ownerId, now);
  if (!known.ok) return { ok: false, status: 500, error: "sites", cause: known.error };

  const seenBy = query.seen_by;
  let q = sb
    .from("assets")
    .select(seenBy ? `${LIST_COLUMNS}, seen:asset_sources(source, removed_at), by:asset_sources!inner(source)` : `${LIST_COLUMNS}, seen:asset_sources(source, removed_at)`)
    .eq("owner", ownerId)
    .in("kind", kinds)
    .in("status", effectiveStatuses(query));
  if (seenBy) q = q.eq("by.source", seenBy).is("by.removed_at", null);
  if (query.criticality) q = q.in("criticality", query.criticality);
  if (query.environment) {
    const named = query.environment.filter((e) => e !== "none");
    const none = query.environment.includes("none");
    if (none && named.length) q = q.or(`environment.is.null,environment.in.(${named.join(",")})`);
    else if (none) q = q.is("environment", null);
    else q = q.in("environment", named);
  }
  if (query.internet_facing) q = q.or(internetFacingFilter(query.internet_facing, now));
  if (query.ownership) {
    const c = ownershipConditions(query.ownership, known.sites);
    if (c.mark !== undefined) q = c.mark === null ? q.is("ownership_mark", null) : q.eq("ownership_mark", c.mark);
    if (c.or) q = q.or(c.or);
    if (c.in) q = q.in("asset_key", c.in);
    if (c.notIn?.length) q = q.not("asset_key", "in", `(${c.notIn.map(quoteValue).join(",")})`);
  }
  if (query.responsible === "me") q = q.eq("responsible_user", input.callerId);
  else if (query.responsible === "unassigned") q = q.is("responsible_user", null).is("responsible_name", null);
  else if (query.responsible) q = q.eq("responsible_user", query.responsible);
  if (query.last_seen_before) q = q.lt("last_seen_at", `${query.last_seen_before}T00:00:00Z`);
  if (query.q) q = q.ilike("label", likePrefix(query.q));
  const cursor = query.cursor ? decodeCursor(query.cursor, query.sort) : null;
  if (cursor) q = q.or(cursorFilter(query.sort, cursor));
  for (const o of sortOrder(query.sort)) q = q.order(o.column, { ascending: o.ascending, ...(o.nullsFirst === undefined ? {} : { nullsFirst: o.nullsFirst }) });

  const { data, error } = await q.limit(pageSize + 1);
  if (error) return { ok: false, status: isMissingSchemaError(error) ? 503 : 500, error: "register", cause: error };
  const rows = ((data ?? []) as unknown as Array<AssetListRow & { seen?: Array<{ source: SourceKind; removed_at: string | null }> | null; by?: unknown }>).map(
    ({ seen, ...r }) => {
      delete r.by; // the seen_by filter's join, not a column
      return { ...r, seen_by: [...new Set((seen ?? []).filter((s) => !s.removed_at).map((s) => s.source))] } as AssetListRow & { seen_by: SourceKind[] };
    }
  );
  const page = rows.slice(0, pageSize);
  const nextCursor = rows.length > pageSize ? cursorFor(query.sort, page[page.length - 1]) : null;

  const [people, tests] = await Promise.all([page.some((r) => r.responsible_user) ? loadTeamPeople(sb, ownerId) : [], reading]);
  const testOf = (r: AssetListRow): ListedTest => {
    if (r.kind !== "web_host" || !tests) return null;
    if (!tests.ok) return "unread";
    const test = tests.byHost.get(r.asset_key);
    return test ? { on: test.on, retestedOn: test.retestedOn } : null;
  };
  const assets = page.map((r) => ({
    ...r,
    internet_facing: effectiveInternetFacing({ derived: r.internet_facing_derived, derivedAt: r.internet_facing_derived_at, manual: r.internet_facing_manual }, now),
    ownership: ownershipOf(r, known.sites),
    responsible_label: responsibleLabel(r, people),
    last_test: testOf(r),
  }));

  const summary = query.cursor || input.pageSize ? null : await loadSummary(sb, ownerId, input.kinds);
  return { ok: true, value: { assets, nextCursor, summary, kinds: input.kinds } };
}

/** The summary strip: counts by kind, and unknown, unassigned and no-criticality-set counts. Null when any count fails. */
async function loadSummary(sb: SupabaseClient, ownerId: string, kinds: AssetKind[]): Promise<RegisterSummary | null> {
  const base = () => sb.from("assets").select("id", { count: "exact", head: true }).eq("owner", ownerId).in("kind", kinds).neq("status", "retired");
  const [byKind, unknown, unassigned, noCriticality] = await Promise.all([
    Promise.all(kinds.map((k) => base().eq("kind", k))),
    base().eq("status", "unknown"),
    base().is("responsible_user", null).is("responsible_name", null),
    base().is("context_updated_at", null),
  ]);
  const all = [...byKind, unknown, unassigned, noCriticality];
  if (all.some((r) => r.error)) return null;
  return {
    byKind: Object.fromEntries(kinds.map((k, i) => [k, byKind[i].count ?? 0])),
    unknown: unknown.count ?? 0,
    unassigned: unassigned.count ?? 0,
    noCriticality: noCriticality.count ?? 0,
  };
}

export type AssetSourceView = { source: SourceKind; source_name: string | null; discovered_via: string | null; first_linked_at: string; last_seen_at: string | null; removed_at: string | null; removed_reason: string | null };
export type AssetEventView = { id: number; at: string; kind: string; from_value: string | null; to_value: string | null; actor: string | null; detail: Record<string, unknown> | null };

export type AssetDetail = {
  asset: AssetListRow & { internet_facing_note: string | null; notes: string | null; retired_at: string | null; status_changed_at: string; ownership_set_at: string | null; ownership_set_by: string | null };
  internet_facing: EffectiveInternetFacing;
  /** Null for anything but a website. */
  ownership: OwnershipState | null;
  responsible_label: string | null;
  /** As in the list, and which test it was when the caller may open it. */
  last_test: (Pick<LastTest, "on" | "retestedOn"> & Partial<Pick<LastTest, "reference" | "engagementId">>) | "unread" | null;
  sources: AssetSourceView[];
  events: AssetEventView[];
  /** What the caller may change. */
  editable: AssetEditField[];
  /** Who may be made responsible; only when the caller may set it. */
  people: TeamPerson[] | null;
  /** Read from the source at request time, never copied (§8.2). Null when it couldn't be read. */
  known: { kind: "web_host"; host: EstateHost | null } | { kind: "device"; device: Record<string, unknown> | null } | { kind: "kit_item"; item: Record<string, unknown> | null } | null;
};

const EVENT_LIMIT = 100;

async function loadAssetRow<T>(sb: SupabaseClient, ownerId: string, id: string, columns: string): Promise<ServiceResult<T | null>> {
  const { data, error } = await sb.from("assets").select(columns).eq("owner", ownerId).eq("id", id).maybeSingle();
  if (error) return { ok: false, status: isMissingSchemaError(error) ? 503 : 500, error: "asset", cause: error };
  return { ok: true, value: (data as T | null) ?? null };
}

/** One asset with its provenance, history and the source's facts. 404 for a device a team member can't see. */
export async function loadAssetDetail(
  sb: SupabaseClient,
  input: { ownerId: string; id: string; role: RegisterRole; kinds: AssetKind[]; now: Date }
): Promise<ServiceResult<AssetDetail>> {
  const read = await loadAssetRow<AssetDetail["asset"]>(sb, input.ownerId, input.id, DETAIL_COLUMNS);
  if (!read.ok) return read;
  const asset = read.value;
  if (!asset || !canViewKind(input.role, asset.kind) || !input.kinds.includes(asset.kind)) return { ok: false, status: 404, error: "Asset not found." };

  const [sources, events, known, tests] = await Promise.all([
    sb.from("asset_sources").select("source, source_name, discovered_via, first_linked_at, last_seen_at, removed_at, removed_reason").eq("owner", input.ownerId).eq("asset_id", asset.id).order("first_linked_at", { ascending: true }),
    sb.from("asset_events").select("id, at, kind, from_value, to_value, actor, detail").eq("owner", input.ownerId).eq("asset_id", asset.id).order("at", { ascending: false }).limit(EVENT_LIMIT),
    loadKnownSites(sb, input.ownerId, input.now),
    asset.kind === "web_host" ? loadLastTests(sb, input.ownerId) : null,
  ]);
  if (!known.ok) return { ok: false, status: 500, error: "sites", cause: known.error };
  if (sources.error) return { ok: false, status: 500, error: "sources", cause: sources.error };
  if (events.error) return { ok: false, status: 500, error: "events", cause: events.error };

  const test = tests?.ok ? (tests.byHost.get(asset.asset_key) ?? null) : null;
  const editable = editableFields(input.role);
  const needPeople = Boolean(asset.responsible_user) || editable.includes("responsible");
  const people = needPeople ? await loadTeamPeople(sb, input.ownerId) : null;

  return {
    ok: true,
    value: {
      asset,
      internet_facing: effectiveInternetFacing({ derived: asset.internet_facing_derived, derivedAt: asset.internet_facing_derived_at, manual: asset.internet_facing_manual }, input.now),
      ownership: ownershipOf(asset, known.sites),
      responsible_label: responsibleLabel(asset, people),
      // Only the account's owner can open a test, so only they are told which one.
      last_test: tests && !tests.ok ? "unread" : test && { on: test.on, retestedOn: test.retestedOn, ...(input.role === "owner" ? { reference: test.reference, engagementId: test.engagementId } : {}) },
      sources: (sources.data ?? []) as AssetSourceView[],
      events: (events.data ?? []) as AssetEventView[],
      editable,
      people: editable.includes("responsible") ? people : null,
      known: await loadKnown(sb, input.ownerId, asset),
    },
  };
}

async function loadKnown(sb: SupabaseClient, ownerId: string, asset: Pick<AssetListRow, "kind" | "asset_key">): Promise<AssetDetail["known"]> {
  try {
    if (asset.kind === "web_host") {
      const map = await loadEstateMap(sb, ownerId);
      if (!map.ok) return null;
      return { kind: "web_host", host: map.map.domains.flatMap((d) => d.hosts).find((h) => h.host === asset.asset_key) ?? null };
    }
    if (asset.kind === "device") {
      const { data, error } = await sb
        .from("agent_devices")
        .select("id, name, hostname, os_family, os_name, os_version, agent_version, patch_status, last_seen_at, revoked_at")
        .eq("owner", ownerId)
        .eq("id", asset.asset_key.slice("device:".length))
        .maybeSingle();
      return error ? null : { kind: "device", device: (data as Record<string, unknown> | null) ?? null };
    }
    if (asset.kind === "kit_item") {
      const { data, error } = await sb
        .from("kit_items")
        .select("id, catalogue_id, other_name, label, model, version, quantity, check_status, checked_at, eol")
        .eq("owner", ownerId)
        .eq("id", asset.asset_key.slice("kit:".length))
        .maybeSingle();
      return error ? null : { kind: "kit_item", item: (data as Record<string, unknown> | null) ?? null };
    }
  } catch {
    return null;
  }
  return null;
}

const EDIT_COLUMNS =
  "id, kind, asset_key, criticality, environment, internet_facing_manual, internet_facing_note, ownership_mark, status, status_reason, responsible_user, responsible_name, display_name, notes";

/**
 * A person's edit (§10.2): checks the role per field, writes the asset, its
 * history and the audit log, and mirrors criticality and environment onto the
 * host's monitored targets (§4.2). The one write path for both the register
 * and the monitored-sites card.
 */
export async function editAsset(
  sb: SupabaseClient,
  input: { ownerId: string; actorId: string; id: string; role: RegisterRole; edit: AssetEdit; now: Date }
): Promise<ServiceResult<{ changed: boolean }>> {
  const read = await loadAssetRow<EditableAsset & { asset_key: string }>(sb, input.ownerId, input.id, EDIT_COLUMNS);
  if (!read.ok) return read;
  const asset = read.value;
  if (!asset || !canViewKind(input.role, asset.kind)) return { ok: false, status: 404, error: "Asset not found." };

  const needsSources = input.edit.status === "active";
  const needsPeople = Boolean(input.edit.responsible_user);
  const [sources, people] = await Promise.all([
    needsSources
      ? sb.from("asset_sources").select("last_seen_at, removed_at").eq("owner", input.ownerId).eq("asset_id", asset.id)
      : Promise.resolve({ data: [], error: null }),
    needsPeople ? loadTeamPeople(sb, input.ownerId) : Promise.resolve([] as TeamPerson[]),
  ]);
  if (sources.error) return { ok: false, status: 500, error: "sources", cause: sources.error };
  if (needsPeople && !people) return { ok: false, status: 500, error: "team", cause: { message: "team lookup failed" } };

  const plan = planAssetEdit({
    asset,
    edit: input.edit,
    role: input.role,
    actorId: input.actorId,
    sources: ((sources.data ?? []) as Array<{ last_seen_at: string | null; removed_at: string | null }>).map((s): Pick<ExistingSource, "lastSeenAt" | "removedAt"> => ({ lastSeenAt: s.last_seen_at, removedAt: s.removed_at })),
    teamUserIds: new Set((people ?? []).map((p) => p.id)),
    now: input.now,
  });
  if (!plan.ok) return { ok: false, status: plan.status, error: plan.error };
  if (Object.keys(plan.patch).length === 0) return { ok: true, value: { changed: false } };

  const mark = plan.patch.ownership_mark;
  if (mark) {
    if (isOffLimits(mark)) {
      const clash = await monitoredHost(sb, input.ownerId, [asset.asset_key]);
      if (!clash.ok) return { ok: false, status: 500, error: "sites", cause: { message: clash.error } };
      if (clash.host) return { ok: false, status: 409, error: stopMonitoringFirst(clash.host) };
    }
    // First, so a failure leaves the asset unchanged and saving again tries both.
    const failed = await followMark(sb, input.ownerId, asset.asset_key, mark, input.now);
    if (failed) return { ok: false, status: 500, error: "review", cause: { message: failed } };
  }

  const { error } = await sb.from("assets").update(plan.patch).eq("owner", input.ownerId).eq("id", asset.id);
  if (error) return { ok: false, status: 500, error: "update", cause: error };

  if (plan.events.length) {
    const nowIso = input.now.toISOString();
    const { error: eventError } = await sb
      .from("asset_events")
      .insert(plan.events.map((e) => ({ ...e, asset_id: asset.id, owner: input.ownerId, at: nowIso, actor: input.actorId })));
    // History is best-effort like the audit log: the edit itself has landed.
    if (eventError) console.error("[assetRegister] history write failed:", eventError.message);
  }
  for (const a of plan.audits) {
    await logAuditEvent(sb, { actorId: input.actorId, ownerId: input.ownerId, action: a.action, resourceType: "asset", resourceId: asset.id, metadata: { ...a.metadata, owner: input.ownerId } });
  }

  if (plan.mirror) {
    try {
      await mirrorTargetContext(sb, input.ownerId, asset.asset_key, plan.mirror);
    } catch (err) {
      return { ok: false, status: 500, error: "mirror", cause: { message: (err as Error).message } };
    }
  }
  // Threat Watch ranks by these, so its scores follow the edit. Best-effort:
  // the next engine run would put them right anyway.
  const ranks = ["criticality", "environment", "internet_facing_manual"].some((k) => k in plan.patch);
  if (ranks && threatWatchEnabled()) await refreshForRegisterAsset(sb, input.ownerId, asset, input.now);
  return { ok: true, value: { changed: true } };
}

/** The asset id for a web host, or null when the register has no row for it (or no table yet). */
export async function findWebHostAsset(sb: SupabaseClient, ownerId: string, host: string): Promise<ServiceResult<string | null> & { missingSchema?: boolean }> {
  const { data, error } = await sb.from("assets").select("id").eq("owner", ownerId).eq("kind", "web_host").eq("asset_key", host).maybeSingle();
  if (error) return isMissingSchemaError(error) ? { ok: true, value: null, missingSchema: true } : { ok: false, status: 500, error: "asset", cause: error };
  return { ok: true, value: (data as { id: string } | null)?.id ?? null };
}
