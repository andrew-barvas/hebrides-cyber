// Bulk actions on a selection of exposures (docs/THREAT-WATCH.md §3.8): the
// same single-row functions the fix tracker uses, run once per row. So every
// rule about one row (the state machine, who may be assigned, the recheck
// limits) holds for a hundred, each row has its own history and audit events,
// and one row's failure is reported against that row and stops nothing else.
//
// Nothing here approves a risk or marks anything fixed: a bulk risk request
// or "not affected" request leaves every row waiting for its own second
// person, and a ticket closes only when a check confirms the fix.
import type { SupabaseClient } from "@supabase/supabase-js";
import { z } from "zod";
import type { RegisterRole } from "../assetRegister/access";
import { canTagAssets, findTag, setAssetTag } from "../assetRegister/tags";
import { logAuditEvent } from "../audit";
import { triggerOnDemandWorkflow, triggerPortToolsWorkflow } from "../onDemandScanTrigger";
import { registerAssets, type ThreatAsset } from "./registerAssets";
import { tellAssignee } from "./assignedNotice";
import { updateExposure } from "./exposureUpdate";
import { requestRecheck, type RecheckDeps } from "./recheck";
import { RISK_REASON_MAX, RISK_REASON_MIN, requestNotAffected, requestRiskAcceptance } from "./riskAcceptance";
import { createThreatTicket, threatTracker } from "./threatTickets";
import { NOT_AFFECTED_JUSTIFICATIONS, VEX_DETAIL_MAX, VEX_DETAIL_MIN } from "./vexJustifications";

export const BULK_MAX = 100;
export const BULK_RECHECK_MAX = 25;
/** Each ticket is a call to someone else's tracker. */
export const BULK_TICKET_MAX = 50;

const ids = z
  .array(z.string().uuid())
  .min(1, "choose at least one")
  .max(BULK_MAX, `at most ${BULK_MAX} at a time`)
  .transform((v) => [...new Set(v.map((id) => id.toLowerCase()))]);

export const bulkSchema = z.discriminatedUnion("action", [
  z.object({ action: z.literal("assign"), ids, assignee: z.string().uuid().nullable() }).strict(),
  z.object({ action: z.literal("tag_add"), ids, tag: z.string().uuid() }).strict(),
  z.object({ action: z.literal("tag_remove"), ids, tag: z.string().uuid() }).strict(),
  z
    .object({
      action: z.literal("request_risk"),
      ids,
      reason: z.string().trim().min(RISK_REASON_MIN).max(RISK_REASON_MAX),
      until: z.string().datetime({ offset: true }),
    })
    .strict(),
  z
    .object({
      action: z.literal("request_not_affected"),
      ids,
      justification: z.enum(NOT_AFFECTED_JUSTIFICATIONS),
      detail: z.string().trim().min(VEX_DETAIL_MIN).max(VEX_DETAIL_MAX),
    })
    .strict(),
  z.object({ action: z.literal("create_ticket"), ids: ids.refine((v) => v.length <= BULK_TICKET_MAX, `at most ${BULK_TICKET_MAX} tickets at a time`) }).strict(),
  z.object({ action: z.literal("recheck"), ids: ids.refine((v) => v.length <= BULK_RECHECK_MAX, `at most ${BULK_RECHECK_MAX} at a time for a check`) }).strict(),
]);
export type BulkAction = z.output<typeof bulkSchema>;

export type BulkRow = { id: string; ok: true; /** False when it was already so. */ changed: boolean } | { id: string; ok: false; error: string };
export type BulkResult = { ok: true; results: BulkRow[]; changed: number; failed: number } | { ok: false; status: 403 | 404 | 409 | 500 | 503; error: string; code?: string };

const POOL = 10;
const GENERIC = "Something went wrong with this one. Try it again.";

/** Run `fn` over every item, `size` at a time. A throw is that row's failure. */
async function pooled<T>(items: readonly T[], size: number, fn: (item: T) => Promise<BulkRow>, idOf: (item: T) => string): Promise<BulkRow[]> {
  const out: BulkRow[] = new Array(items.length);
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const i = next++;
      try {
        out[i] = await fn(items[i]);
      } catch (err) {
        console.error(`[threatWatch] bulk action on ${idOf(items[i])} failed: ${(err as Error).message}`);
        out[i] = { id: idOf(items[i]), ok: false, error: GENERIC };
      }
    }
  };
  await Promise.all(Array.from({ length: Math.min(size, items.length) }, worker));
  return out;
}

type ExposureRef = { id: string; threat_id: string; asset_id: string; assignee: string | null };

/** A row's failure in words: our own database's text stays in the log. */
const refused = (id: string, f: { status: number; error: string }): BulkRow => {
  if (f.status === 500) console.error(`[threatWatch] bulk action on ${id} failed: ${f.error}`);
  return { id, ok: false, error: f.status === 500 ? GENERIC : f.error };
};

export async function runBulk(
  supabase: SupabaseClient,
  args: { ownerId: string; actorId: string; role: RegisterRole; action: BulkAction; now?: Date; recheckDeps?: Partial<RecheckDeps> }
): Promise<BulkResult> {
  const { ownerId, actorId, action } = args;
  const now = args.now ?? new Date();
  const { data, error } = await supabase.from("threat_exposures").select("id, threat_id, asset_id, assignee").eq("owner", ownerId).in("id", action.ids);
  if (error) return { ok: false, status: 500, error: error.message };
  const found = new Map(((data ?? []) as ExposureRef[]).map((r) => [r.id, r]));
  /** Another account's exposure is simply not found. */
  const missing = (id: string): BulkRow => ({ id, ok: false, error: "Exposure not found" });

  let results: BulkRow[];
  if (action.action === "assign") {
    results = await pooled(
      action.ids,
      POOL,
      async (id) => {
        const row = found.get(id);
        if (!row) return missing(id);
        const r = await updateExposure(supabase, { ownerId, actorId, threatId: row.threat_id, exposureId: id, update: { assignee: action.assignee }, now, source: "bulk" });
        return r.ok ? { id, ok: true, changed: row.assignee !== action.assignee } : refused(id, r);
      },
      (id) => id
    );
    if (action.assignee) await tellAssignee(supabase, { ownerId, actorId, assigneeId: action.assignee, count: results.filter((r) => r.ok && r.changed).length });
  } else if (action.action === "request_risk") {
    results = await pooled(
      action.ids,
      POOL,
      async (id) => {
        if (!found.has(id)) return missing(id);
        const r = await requestRiskAcceptance(supabase, { ownerId, actorId, exposureId: id, reason: action.reason, until: action.until, now });
        return r.ok ? { id, ok: true, changed: true } : refused(id, r);
      },
      (id) => id
    );
  } else if (action.action === "request_not_affected") {
    results = await pooled(
      action.ids,
      POOL,
      async (id) => {
        if (!found.has(id)) return missing(id);
        const r = await requestNotAffected(supabase, { ownerId, actorId, role: args.role, exposureId: id, justification: action.justification, detail: action.detail, now });
        return r.ok ? { id, ok: true, changed: true } : refused(id, r);
      },
      (id) => id
    );
  } else if (action.action === "create_ticket") {
    const tracker = await threatTracker(supabase, ownerId);
    if ("ok" in tracker) return { ok: false, status: tracker.status === 409 ? 409 : 500, error: tracker.error, code: tracker.code };
    results = await pooled(
      action.ids,
      3,
      async (id) => {
        if (!found.has(id)) return missing(id);
        const r = await createThreatTicket(supabase, { ownerId, actorId, exposureId: id, tracker, source: "bulk" });
        return r.ok ? { id, ok: true, changed: r.created } : refused(id, r);
      },
      (id) => id
    );
  } else if (action.action === "recheck") {
    // One at a time, so the account's limit is counted fairly, and one worker
    // run started at the end for all of them.
    let web = false;
    let ports = false;
    const deps: Partial<RecheckDeps> = {
      dispatchWeb: async () => (web = true),
      dispatchPortTools: async () => (ports = true),
    };
    results = await pooled(
      action.ids,
      1,
      async (id) => {
        if (!found.has(id)) return missing(id);
        const r = await requestRecheck(supabase, { ownerId, actorId, exposureId: id, now, deps: { ...args.recheckDeps, ...deps } });
        return r.ok ? { id, ok: true, changed: true } : refused(id, r);
      },
      (id) => id
    );
    // Best-effort, like a single recheck: what isn't started now runs with the daily scans.
    if (ports) await (args.recheckDeps?.dispatchPortTools ?? triggerPortToolsWorkflow)();
    if (web) await (args.recheckDeps?.dispatchWeb ?? triggerOnDemandWorkflow)();
  } else {
    if (!canTagAssets(args.role)) return { ok: false, status: 403, error: "Your team role can't change tags." };
    const tag = await findTag(supabase, ownerId, action.tag);
    if (!tag.ok) return tag.status === 403 || tag.status === 409 ? { ok: false, status: 500, error: tag.error } : { ok: false, status: tag.status, error: tag.error };
    const assets = new Map<string, ThreatAsset>();
    const assetIds = [...new Set([...found.values()].map((r) => r.asset_id))];
    if (assetIds.length > 0) {
      const read = await supabase.from("threat_assets").select("id, kind, asset_key, label").eq("owner", ownerId).in("id", assetIds);
      if (read.error) return { ok: false, status: 500, error: read.error.message };
      for (const a of (read.data ?? []) as ThreatAsset[]) assets.set(a.id, a);
    }
    const register = await registerAssets(supabase, ownerId, [...assets.values()]);
    if (!register.ok) return { ok: false, status: register.status === 503 ? 503 : 500, error: register.error };
    // Two threats on one website are one asset: it is tagged once, and both
    // rows get that answer.
    const done = new Map<string, Promise<Awaited<ReturnType<typeof setAssetTag>>>>();
    results = await pooled(
      action.ids,
      POOL,
      async (id) => {
        const asset = register.byId.get(found.get(id)?.asset_id ?? "");
        if (!asset) return missing(id);
        const first = !done.has(asset.id);
        if (first) done.set(asset.id, setAssetTag(supabase, { ownerId, actorId, role: args.role, asset, tag: tag.tag, on: action.action === "tag_add", now }));
        const r = await done.get(asset.id)!;
        return r.ok ? { id, ok: true, changed: first && r.changed } : refused(id, r);
      },
      (id) => id
    );
  }

  const changed = results.filter((r) => r.ok && r.changed).length;
  const failed = results.filter((r) => !r.ok).length;
  // Each change above has its own audit event. This one says they were one action.
  await logAuditEvent(supabase, {
    actorId,
    ownerId,
    action: "threat_exposure.bulk_action",
    resourceType: "threat_exposure",
    resourceId: null,
    metadata: { action: action.action, selected: action.ids.length, changed, failed, ids: action.ids },
  });
  return { ok: true, results, changed, failed };
}
