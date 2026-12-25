// The asset register's I/O (docs/ASSET-REGISTER.md §7). Reads the assets a
// sync touches, applies planAssetSync()'s plan, runs the per-owner reconcile
// and mirrors context onto monitored targets. The decisions all live in the
// pure modules beside this one.
//
// The hooks are best-effort, the same "never load-bearing" contract as
// syncAssetInventory(): a failure is logged and left for the reconcile job,
// never thrown into the scan, the agent report or the kit edit. Before the
// migration (a missing table) they do nothing.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "../dbErrors";
import { readAllRows } from "../pagedRead";
import type { Criticality, Environment } from "../targetCriticality";
import { assetRef, webHostKey, type AssetKind } from "./keys";
import { compact, observeDevice, observeInventoryHost, observeKitItem, observeMonitoredTarget, type DeviceRow, type InventoryRow, type KitRow, type MonitoredTargetRow } from "./observe";
import {
  planAssetSync,
  type AssetSyncPlan,
  type ExistingAsset,
  type ExistingSource,
  type SourceKind,
  type SourceObservation,
} from "./sync";

const ASSET_COLUMNS =
  "id, kind, asset_key, label, status, status_reason, retired_at, reappeared_at, criticality, environment, context_updated_at, first_seen_at, last_seen_at, internet_facing_derived, internet_facing_derived_at";
const SOURCE_COLUMNS = "id, asset_id, source, source_id, discovered_via, first_linked_at, last_seen_at, removed_at, removed_reason";

const IN_CHUNK = 200;
const WRITE_CHUNK = 500;
const PAGE = 1000;

type DbError = { code?: string | null; message?: string } | null;

export class RegisterReadError extends Error {
  constructor(
    message: string,
    readonly missingSchema: boolean
  ) {
    super(message);
  }
}

function chunks<T>(items: readonly T[], size: number): T[][] {
  const out: T[][] = [];
  for (let i = 0; i < items.length; i += size) out.push(items.slice(i, i + size));
  return out;
}

function fail(what: string, error: DbError): never {
  throw new RegisterReadError(`${what}: ${error?.message ?? "unknown error"}`, isMissingSchemaError(error));
}

type AssetRow = {
  id: string;
  kind: AssetKind;
  asset_key: string;
  label: string;
  status: ExistingAsset["status"];
  status_reason: ExistingAsset["statusReason"];
  retired_at: string | null;
  reappeared_at: string | null;
  criticality: Criticality;
  environment: Environment | null;
  context_updated_at: string | null;
  first_seen_at: string | null;
  last_seen_at: string | null;
  internet_facing_derived: boolean | null;
  internet_facing_derived_at: string | null;
};

type SourceRow = {
  id: string;
  asset_id: string;
  source: SourceKind;
  source_id: string;
  discovered_via: string | null;
  first_linked_at: string;
  last_seen_at: string | null;
  removed_at: string | null;
  removed_reason: ExistingSource["removedReason"];
};

export function toExisting(row: AssetRow, sources: SourceRow[]): ExistingAsset {
  return {
    id: row.id,
    kind: row.kind,
    assetKey: row.asset_key,
    label: row.label,
    status: row.status,
    statusReason: row.status_reason,
    retiredAt: row.retired_at,
    reappearedAt: row.reappeared_at,
    criticality: row.criticality,
    environment: row.environment,
    contextUpdatedAt: row.context_updated_at,
    firstSeenAt: row.first_seen_at,
    lastSeenAt: row.last_seen_at,
    internetFacingDerived: row.internet_facing_derived,
    internetFacingDerivedAt: row.internet_facing_derived_at,
    sources: sources.map((s) => ({
      source: s.source,
      sourceId: s.source_id,
      discoveredVia: s.discovered_via,
      firstLinkedAt: s.first_linked_at,
      lastSeenAt: s.last_seen_at,
      removedAt: s.removed_at,
      removedReason: s.removed_reason,
    })),
  };
}

/**
 * The owner's assets with their links: all of them, or only the given
 * (kind, key) pairs. Throws RegisterReadError on a failed read.
 */
export async function loadExistingAssets(sb: SupabaseClient, owner: string, only?: ReadonlyArray<{ kind: AssetKind; key: string }>): Promise<ExistingAsset[]> {
  const rows: AssetRow[] = [];
  if (only) {
    const byKind = new Map<AssetKind, Set<string>>();
    for (const o of only) byKind.set(o.kind, (byKind.get(o.kind) ?? new Set()).add(o.key));
    for (const [kind, keys] of byKind) {
      for (const part of chunks([...keys], IN_CHUNK)) {
        const { data, error } = await sb.from("assets").select(ASSET_COLUMNS).eq("owner", owner).eq("kind", kind).in("asset_key", part);
        if (error) fail("assets", error);
        rows.push(...((data ?? []) as AssetRow[]));
      }
    }
  } else {
    for (let from = 0; ; from += PAGE) {
      const { data, error } = await sb.from("assets").select(ASSET_COLUMNS).eq("owner", owner).order("id").range(from, from + PAGE - 1);
      if (error) fail("assets", error);
      rows.push(...((data ?? []) as AssetRow[]));
      if (!data || data.length < PAGE) break;
    }
  }
  const sourcesByAsset = new Map<string, SourceRow[]>();
  for (const part of chunks(rows.map((r) => r.id), IN_CHUNK)) {
    const read = await readAllRows<SourceRow>(() => sb.from("asset_sources").select(SOURCE_COLUMNS).eq("owner", owner).in("asset_id", part));
    if (!read.ok) fail("asset_sources", read.error);
    for (const s of read.rows) {
      const list = sourcesByAsset.get(s.asset_id);
      if (list) list.push(s);
      else sourcesByAsset.set(s.asset_id, [s]);
    }
  }
  return rows.map((r) => toExisting(r, sourcesByAsset.get(r.id) ?? []));
}

export type ApplyResult = { inserted: number; updated: number; sources: number; events: number };

/** Writes a plan. Throws on a failed write; the caller decides what that means. */
export async function applySyncPlan(sb: SupabaseClient, owner: string, plan: AssetSyncPlan, existing: readonly ExistingAsset[], now: Date): Promise<ApplyResult> {
  const nowIso = now.toISOString();
  const ids = new Map(existing.map((a) => [assetRef(a.kind, a.assetKey), a.id]));

  for (const part of chunks(plan.inserts, WRITE_CHUNK)) {
    const rows = part.map((insert) => {
      const row: Partial<typeof insert> = { ...insert };
      delete row.ref; // the plan's own key, not a column
      return { ...row, owner, created_at: nowIso, updated_at: nowIso };
    });
    // A hook and the reconcile job can race to create one asset: the loser keeps the winner's row.
    const { error } = await sb.from("assets").upsert(rows, { onConflict: "owner,kind,asset_key", ignoreDuplicates: true });
    if (error) throw new Error(`assets insert: ${error.message}`);
  }
  if (plan.inserts.length) {
    const created = await loadIds(sb, owner, plan.inserts.map((i) => ({ kind: i.kind, key: i.asset_key })));
    for (const [ref, id] of created) ids.set(ref, id);
  }

  for (const part of chunks(plan.updates, 20)) {
    const results = await Promise.all(
      part.map((u) => sb.from("assets").update({ ...u.patch, updated_at: nowIso }).eq("id", u.id).eq("owner", owner))
    );
    const bad = results.find((r) => r.error);
    if (bad?.error) throw new Error(`assets update: ${bad.error.message}`);
  }

  const sourceRows = compact(
    plan.sources.map(({ ref, ...s }) => {
      const asset_id = ids.get(ref);
      return asset_id ? { ...s, asset_id, owner } : null;
    })
  );
  for (const part of chunks(sourceRows, WRITE_CHUNK)) {
    const { error } = await sb.from("asset_sources").upsert(part, { onConflict: "asset_id,source,source_id" });
    if (error) throw new Error(`asset_sources upsert: ${error.message}`);
  }

  const eventRows = compact(
    plan.events.map(({ ref, ...e }) => {
      const asset_id = ids.get(ref);
      return asset_id ? { ...e, asset_id, owner, at: nowIso, actor: null } : null;
    })
  );
  for (const part of chunks(eventRows, WRITE_CHUNK)) {
    const { error } = await sb.from("asset_events").insert(part);
    if (error) throw new Error(`asset_events insert: ${error.message}`);
  }

  return { inserted: plan.inserts.length, updated: plan.updates.length, sources: sourceRows.length, events: eventRows.length };
}

async function loadIds(sb: SupabaseClient, owner: string, refs: ReadonlyArray<{ kind: AssetKind; key: string }>): Promise<Map<string, string>> {
  const out = new Map<string, string>();
  const byKind = new Map<AssetKind, string[]>();
  for (const r of refs) byKind.set(r.kind, [...(byKind.get(r.kind) ?? []), r.key]);
  for (const [kind, keys] of byKind) {
    for (const part of chunks(keys, IN_CHUNK)) {
      const { data, error } = await sb.from("assets").select("id, asset_key").eq("owner", owner).eq("kind", kind).in("asset_key", part);
      if (error) throw new Error(`assets ids: ${error.message}`);
      for (const r of (data ?? []) as Array<{ id: string; asset_key: string }>) out.set(assetRef(kind, r.asset_key), r.id);
    }
  }
  return out;
}

/**
 * The hook path: register what one writer just saw. `alsoKeys` adds assets
 * the observations may not mention (a host whose monitored target was just
 * deleted), and `completeSources` says the observations list every row of
 * that source for those assets. Never throws; false when it didn't run.
 */
export async function recordObservations(
  sb: SupabaseClient,
  owner: string,
  observations: SourceObservation[],
  opts: { completeSources?: SourceKind[]; alsoKeys?: Array<{ kind: AssetKind; key: string }>; now?: Date; context?: string } = {}
): Promise<boolean> {
  const keys = [...observations.map((o) => ({ kind: o.kind, key: o.assetKey })), ...(opts.alsoKeys ?? [])];
  if (keys.length === 0) return true;
  const now = opts.now ?? new Date();
  try {
    const existing = await loadExistingAssets(sb, owner, keys);
    const plan = planAssetSync({ existing, observations, completeSources: opts.completeSources, now });
    await applySyncPlan(sb, owner, plan, existing, now);
    return true;
  } catch (err) {
    if (err instanceof RegisterReadError && err.missingSchema) return false;
    console.error(`[assetRegister] ${opts.context ?? "sync"} failed:`, (err as Error).message);
    return false;
  }
}

// ---- Hooks, one per writer (§7.1) ------------------------------------------------------

/** After a scan's asset_inventory upsert: the root and every subdomain. */
export function syncInventoryHosts(
  sb: SupabaseClient,
  owner: string,
  rows: Array<InventoryRow & { kind?: string }>,
  opts: { source?: "scan_inventory" | "easm"; discoveredVia?: (row: InventoryRow) => string | null; rootReachedAt?: string | null; rootHost?: string | null } = {}
): Promise<boolean> {
  const root = webHostKey(opts.rootHost ?? null);
  const observations = compact(
    rows.map((r) =>
      observeInventoryHost(r, opts.source ?? "scan_inventory", opts.discoveredVia?.(r) ?? null, root && webHostKey(r.hostname) === root ? opts.rootReachedAt ?? null : null)
    )
  );
  return recordObservations(sb, owner, observations, { context: opts.source ?? "scan_inventory" });
}

/** Every monitored target for these hosts, as they now stand (add, delete, context edit). */
export async function syncMonitoredHosts(sb: SupabaseClient, owner: string, hosts: string[]): Promise<boolean> {
  const wanted = new Set(compact(hosts.map((h) => webHostKey(h))));
  if (wanted.size === 0) return true;
  const rows = await readMonitoredTargets(sb, owner);
  if (!rows.ok) return false;
  const observations = compact(rows.rows.map(observeMonitoredTarget)).filter((o) => wanted.has(o.assetKey));
  return recordObservations(sb, owner, observations, {
    completeSources: ["monitored_target"],
    alsoKeys: [...wanted].map((key) => ({ kind: "web_host" as const, key })),
    context: "monitored_target",
  });
}

export function syncDevice(sb: SupabaseClient, owner: string, device: DeviceRow): Promise<boolean> {
  return recordObservations(sb, owner, [observeDevice(device)], { context: "agent_device" });
}

export function syncKitItem(sb: SupabaseClient, owner: string, item: KitRow): Promise<boolean> {
  return recordObservations(sb, owner, [observeKitItem(item)], { context: "kit_item" });
}

/** A kit item was deleted: its link is removed and the asset goes unknown, with Retire offered. */
export function syncKitItemDeleted(sb: SupabaseClient, owner: string, itemId: string): Promise<boolean> {
  return recordObservations(sb, owner, [], {
    completeSources: ["kit_item"],
    alsoKeys: [{ kind: "kit_item", key: `kit:${itemId}` }],
    context: "kit_item delete",
  });
}

// ---- Context mirror (§4.2) -------------------------------------------------------------

/** Writes criticality and environment onto every monitored target for the host. Throws on failure. */
export async function mirrorTargetContext(
  sb: SupabaseClient,
  owner: string,
  host: string,
  context: { criticality: Criticality; environment: Environment | null }
): Promise<number> {
  const rows = await readMonitoredTargets(sb, owner);
  if (!rows.ok) throw new Error("monitored_targets read failed");
  const ids = rows.rows.filter((r) => webHostKey(r.target_url) === host).map((r) => r.id);
  if (ids.length === 0) return 0;
  const { error } = await sb.from("monitored_targets").update({ criticality: context.criticality, environment: context.environment }).eq("owner", owner).in("id", ids);
  if (error) throw new Error(`monitored_targets mirror: ${error.message}`);
  return ids.length;
}

// ---- Source reads ----------------------------------------------------------------------

type SourceRead<T> = { ok: true; rows: T[] } | { ok: false; missing: boolean };

async function readMonitoredTargets(sb: SupabaseClient, owner: string): Promise<SourceRead<MonitoredTargetRow>> {
  const full = await readAllRows<MonitoredTargetRow>(() => sb.from("monitored_targets").select("id, target_url, criticality, environment").eq("owner", owner));
  if (full.ok) return full;
  if (!isMissingSchemaError(full.error)) return { ok: false, missing: false };
  // Before 067: no context columns, every site is normal.
  const bare = await readAllRows<MonitoredTargetRow>(() => sb.from("monitored_targets").select("id, target_url").eq("owner", owner));
  return bare.ok ? bare : { ok: false, missing: isMissingSchemaError(bare.error) };
}

async function readPaged<T>(sb: SupabaseClient, table: string, columns: string, owner: string): Promise<SourceRead<T>> {
  const rows: T[] = [];
  for (let from = 0; ; from += PAGE) {
    const { data, error } = await sb.from(table).select(columns).eq("owner", owner).order("id").range(from, from + PAGE - 1);
    if (error) return { ok: false, missing: isMissingSchemaError(error) };
    rows.push(...((data ?? []) as T[]));
    if (!data || data.length < PAGE) return { ok: true, rows };
  }
}

// ---- Reconcile (§7.2) ------------------------------------------------------------------

export type ReconcileResult = {
  ok: boolean;
  /** Sources read successfully and applied. */
  completeSources: SourceKind[];
  /** Sources whose read failed: nothing about them changed. */
  failedSources: SourceKind[];
  applied: ApplyResult | null;
  error?: string;
};

/**
 * One owner's full reconcile: reads every source, plans against every asset,
 * writes only the differences. A failed source read changes nothing about
 * that source (rule 7). A source whose table doesn't exist yet is skipped,
 * neither complete nor failed. The first run is the phase 1 back-fill.
 */
export async function reconcileOwner(sb: SupabaseClient, owner: string, now: Date = new Date()): Promise<ReconcileResult> {
  let existing: ExistingAsset[];
  try {
    existing = await loadExistingAssets(sb, owner);
  } catch (err) {
    return { ok: false, completeSources: [], failedSources: [], applied: null, error: (err as Error).message };
  }

  const [targets, inventory, devices, kit] = await Promise.all([
    readMonitoredTargets(sb, owner),
    readPaged<InventoryRow & { review_state?: string }>(sb, "asset_inventory", "id, hostname, first_seen_at, last_seen_at, review_state", owner),
    readPaged<DeviceRow>(sb, "agent_devices", "id, name, last_seen_at, revoked_at", owner),
    readPaged<KitRow>(sb, "kit_items", "id, label, model, catalogue_id, other_name", owner),
  ]);

  const complete: SourceKind[] = [];
  const failed: SourceKind[] = [];
  const observations: SourceObservation[] = [];
  const track = (read: SourceRead<unknown>, sources: SourceKind[]) => {
    if (read.ok) complete.push(...sources);
    else if (!read.missing) failed.push(...sources);
  };

  track(targets, ["monitored_target"]);
  if (targets.ok) observations.push(...compact(targets.rows.map(observeMonitoredTarget)));

  // An inventory row refreshes whichever links already point at it (a scan's or EASM's), else it is a scan's.
  track(inventory, ["scan_inventory", "easm"]);
  if (inventory.ok) {
    const linkedAs = new Map<string, SourceKind[]>();
    for (const a of existing) {
      for (const s of a.sources) {
        if (s.source === "scan_inventory" || s.source === "easm") linkedAs.set(s.sourceId, [...(linkedAs.get(s.sourceId) ?? []), s.source]);
      }
    }
    for (const row of inventory.rows) {
      // A host the customer said isn't theirs is never added. One already here was retired when they said so.
      if (row.review_state === "rejected" && !linkedAs.has(row.id)) continue;
      for (const source of linkedAs.get(row.id) ?? ["scan_inventory"]) {
        const o = observeInventoryHost(row, source as "scan_inventory" | "easm");
        if (o) observations.push(o);
      }
    }
  }

  track(devices, ["agent_device"]);
  if (devices.ok) observations.push(...devices.rows.map(observeDevice));

  track(kit, ["kit_item"]);
  if (kit.ok) observations.push(...kit.rows.map(observeKitItem));

  const plan = planAssetSync({ existing, observations, completeSources: complete, failedSources: failed, now });
  try {
    const applied = await applySyncPlan(sb, owner, plan, existing, now);
    return { ok: failed.length === 0, completeSources: complete, failedSources: failed, applied };
  } catch (err) {
    return { ok: false, completeSources: [], failedSources: [...new Set([...complete, ...failed])], applied: null, error: (err as Error).message };
  }
}

export const SYNC_RUN_SOURCES: SourceKind[] = ["monitored_target", "scan_inventory", "easm", "agent_device", "kit_item"];

/**
 * Records each source's outcome in asset_sync_runs and returns the sources
 * that have now failed exactly three times in a row: the caller raises one
 * Sentry event for those, not one per run.
 */
export async function recordSyncRuns(sb: SupabaseClient, owner: string, result: ReconcileResult, now: Date): Promise<SourceKind[]> {
  const nowIso = now.toISOString();
  const { data, error } = await sb.from("asset_sync_runs").select("source, error_count").eq("owner", owner);
  if (error) return [];
  const counts = new Map(((data ?? []) as Array<{ source: SourceKind; error_count: number }>).map((r) => [r.source, r.error_count]));
  // Two upserts, each with the same columns in every row, so neither overwrites the other's watermark.
  const failedRows: Array<{ owner: string; source: SourceKind; last_error_at: string; error_count: number }> = [];
  const okRows: Array<{ owner: string; source: SourceKind; last_ok_at: string; error_count: number }> = [];
  const alert: SourceKind[] = [];
  for (const source of SYNC_RUN_SOURCES) {
    if (result.failedSources.includes(source)) {
      const n = (counts.get(source) ?? 0) + 1;
      if (n === 3) alert.push(source);
      failedRows.push({ owner, source, last_error_at: nowIso, error_count: n });
    } else if (result.completeSources.includes(source)) {
      okRows.push({ owner, source, last_ok_at: nowIso, error_count: 0 });
    }
  }
  if (failedRows.length) await sb.from("asset_sync_runs").upsert(failedRows, { onConflict: "owner,source" });
  if (okRows.length) await sb.from("asset_sync_runs").upsert(okRows, { onConflict: "owner,source" });
  return alert;
}

/** Every account with anything the register tracks: the reconcile job's work list. Throws on a failed read. */
export async function listRegisterOwners(sb: SupabaseClient): Promise<string[]> {
  const owners = new Set<string>();
  for (const table of ["monitored_targets", "asset_inventory", "agent_devices", "kit_items", "assets"]) {
    for (let from = 0; ; from += PAGE) {
      const { data, error } = await sb.from(table).select("owner").order("owner").range(from, from + PAGE - 1);
      if (error) {
        if (isMissingSchemaError(error)) break;
        throw new Error(`${table}: ${error.message}`);
      }
      for (const r of (data ?? []) as Array<{ owner: string }>) owners.add(r.owner);
      if (!data || data.length < PAGE) break;
    }
  }
  return [...owners].sort();
}
