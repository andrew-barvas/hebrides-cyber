// "Am I affected?" reads (docs/THREAT-WATCH.md §3.1 "your status", §3.2, §11).
//
// - loadYourStatus(): the board's per-threat counts, from
//   threat_owner_summaries only (never counted on request).
// - loadExposurePage(): one threat's per-asset rows for one account,
//   cursor-paginated on (last_changed_at desc, id desc), with the reason and
//   confidence in words. Evidence is limited to what the engine recorded:
//   source, observed values, rule, catalogue version, time.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "../dbErrors";
import { chunk, readAllRows } from "../pagedRead";
import type { Evidence } from "./engine";
import { ASSET_KIND_LABELS, CONFIDENCE_LABELS, NOT_SEEN_CAVEAT, VERDICT_LABELS, confidenceText, isReason, nextStepText, reasonText, type AssetKind, type Confidence, type Verdict } from "./reasons";
import type { CheckError } from "./reconcile";
import { STATUS_LABELS, type ExposureStatus } from "./transitions";

export type YourStatus = { exposed: number; possibly: number; notSeen: number; error: number; fixed: number; checkFailed: number; updatedAt: string };

/** Per-threat counts for one account. Empty when the engine hasn't run for it (or before migration 092). */
export async function loadYourStatus(supabase: SupabaseClient, ownerId: string, threatIds: string[]): Promise<{ ok: true; byThreat: Map<string, YourStatus> } | { ok: false; error: string }> {
  const byThreat = new Map<string, YourStatus>();
  if (threatIds.length === 0) return { ok: true, byThreat };
  const { data, error } = await supabase
    .from("threat_owner_summaries")
    .select("threat_id, exposed, possibly, not_seen, error, fixed, check_failed, updated_at")
    .eq("owner", ownerId)
    .in("threat_id", threatIds);
  if (error) return isMissingSchemaError(error) ? { ok: true, byThreat } : { ok: false, error: error.message };
  type Row = { threat_id: string; exposed: number; possibly: number; not_seen: number; error: number; fixed: number; check_failed: number; updated_at: string };
  for (const r of (data ?? []) as Row[]) {
    byThreat.set(r.threat_id, { exposed: r.exposed, possibly: r.possibly, notSeen: r.not_seen, error: r.error, fixed: r.fixed, checkFailed: r.check_failed, updatedAt: r.updated_at });
  }
  return { ok: true, byThreat };
}

export type ExposureView = {
  id: string;
  asset: { kind: AssetKind; kindLabel: string; label: string };
  verdict: Verdict;
  verdictLabel: string;
  confidence: Confidence;
  confidenceLabel: string;
  /** Where the confidence comes from, in words. */
  confidenceText: string;
  reason: string;
  /** The reason in plain words. */
  reasonText: string;
  /** What would settle it or put it right; null when the reason says so itself. */
  nextStep: string | null;
  /** "That isn't proof it's absent..." on every Not seen row. */
  caveat: string | null;
  evidence: Evidence;
  status: ExposureStatus | null;
  statusLabel: string | null;
  firstSeenAt: string;
  lastCheckedAt: string;
  lastChangedAt: string;
  /** The last check failed and the verdict shown is the last good one. */
  checkError: { text: string; at: string } | null;
};

export type ExposureDbRow = {
  id: string;
  asset_id: string;
  verdict: Verdict;
  confidence: Confidence;
  reason: string;
  evidence: Evidence | null;
  status: ExposureStatus | null;
  check_error: CheckError | null;
  first_seen_at: string;
  last_checked_at: string;
  last_changed_at: string;
};

const str = (v: unknown): string | null => (typeof v === "string" && v ? v : null);

/** Pure: one row as the dashboard shows it. */
export function toExposureView(row: ExposureDbRow, asset: { kind: AssetKind; label: string } | undefined): ExposureView {
  const kind: AssetKind = asset?.kind ?? "web_host";
  const evidence: Evidence = row.evidence && typeof row.evidence === "object" ? row.evidence : { source: "unknown", observed: {}, ruleId: null, catalogueVersion: 0, observedAt: null };
  const o = evidence.observed ?? {};
  const ctx = { product: str(o.product), version: str(o.version), packagedBy: str(o.packagedBy), kb: str(o.kb), feature: str(o.condition) ?? str(o.feature), note: str(o.note) };
  const source = kind === "device" ? "agent" : kind === "kit_item" ? "kit" : kind === "service" ? "service" : "web";
  return {
    id: row.id,
    asset: { kind, kindLabel: ASSET_KIND_LABELS[kind], label: asset?.label ?? "Unknown asset" },
    verdict: row.verdict,
    verdictLabel: VERDICT_LABELS[row.verdict],
    confidence: row.confidence,
    confidenceLabel: CONFIDENCE_LABELS[row.confidence],
    confidenceText: row.verdict === "error" ? "We couldn't read the evidence this time." : confidenceText(row.confidence, source),
    reason: row.reason,
    reasonText: isReason(row.reason) ? reasonText(row.reason, ctx) : "",
    nextStep: isReason(row.reason) ? nextStepText(row.reason, kind) : null,
    caveat: row.verdict === "not_seen" ? NOT_SEEN_CAVEAT : null,
    evidence,
    status: row.status,
    statusLabel: row.status ? STATUS_LABELS[row.status] : null,
    firstSeenAt: row.first_seen_at,
    lastCheckedAt: row.last_checked_at,
    lastChangedAt: row.last_changed_at,
    checkError: row.check_error && isReason(row.check_error.reason)
      ? { text: `${reasonText(row.check_error.reason, { note: row.check_error.note })} We're showing the last result we could confirm.`, at: row.check_error.at }
      : null,
  };
}

// ---- Cursor ---------------------------------------------------------------------------------

const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function encodeCursor(row: { last_changed_at: string; id: string }): string {
  return Buffer.from(`${row.last_changed_at}|${row.id}`, "utf8").toString("base64url");
}

/** The cursor's (time, id), or null when it isn't one we issued: it ends up in a filter, so it is checked strictly. */
export function decodeCursor(cursor: string): { at: string; id: string } | null {
  if (!/^[A-Za-z0-9_-]{1,200}$/.test(cursor)) return null;
  const [at, id, extra] = Buffer.from(cursor, "base64url").toString("utf8").split("|");
  if (extra !== undefined || !at || !id || !ISO_RE.test(at) || !UUID_RE.test(id)) return null;
  return { at, id };
}

export const EXPOSURE_PAGE_MAX = 100;

export type ExposurePage = { ok: true; exposures: ExposureView[]; nextCursor: string | null } | { ok: false; status: 400 | 500 | 503; error: string };

/** The public API's filters (§7.2). Each is optional; together they AND. */
export type ExposureFilters = { verdict?: Verdict; status?: ExposureStatus; assetKind?: AssetKind };

/** The order the queries use: Postgres writes these times so that they sort as text. */
const newestFirst = (a: ExposureDbRow, b: ExposureDbRow) => (a.last_changed_at === b.last_changed_at ? (a.id < b.id ? 1 : -1) : a.last_changed_at < b.last_changed_at ? 1 : -1);

export async function loadExposurePage(supabase: SupabaseClient, ownerId: string, threatId: string, opts: { cursor?: string | null; limit?: number; filters?: ExposureFilters } = {}): Promise<ExposurePage> {
  const limit = Math.max(1, Math.min(EXPOSURE_PAGE_MAX, Math.floor(opts.limit ?? 50)));
  const cursor = opts.cursor ? decodeCursor(opts.cursor) : null;
  if (opts.cursor && !cursor) return { ok: false, status: 400, error: "That page link isn't valid. Reload the page." };
  const f = opts.filters ?? {};
  const failed = (error: { message: string; code?: string }): ExposurePage => (isMissingSchemaError(error) ? { ok: false, status: 503, error: "not migrated" } : { ok: false, status: 500, error: error.message });

  /** The newest exposures past the cursor, one more than the page needs; of these assets only, when given. */
  const newest = (assetIds: string[] | null) => {
    let query = supabase
      .from("threat_exposures")
      .select("id, asset_id, verdict, confidence, reason, evidence, status, check_error, first_seen_at, last_checked_at, last_changed_at")
      .eq("owner", ownerId)
      .eq("threat_id", threatId);
    if (f.verdict) query = query.eq("verdict", f.verdict);
    if (f.status) query = query.eq("status", f.status);
    if (assetIds) query = query.in("asset_id", assetIds);
    // Quoted: the time carries ":" and ".", which PostgREST's filter syntax reserves.
    if (cursor) query = query.or(`last_changed_at.lt."${cursor.at}",and(last_changed_at.eq."${cursor.at}",id.lt.${cursor.id})`);
    return query.order("last_changed_at", { ascending: false }).order("id", { ascending: false }).limit(limit + 1);
  };

  let parts: Array<string[] | null> = [null];
  if (f.assetKind) {
    // The kind lives on the asset: narrow to this account's assets of that kind.
    const kind = f.assetKind;
    const kindAssets = await readAllRows<{ id: string }>(() => supabase.from("threat_assets").select("id").eq("owner", ownerId).eq("kind", kind));
    if (!kindAssets.ok) return failed(kindAssets.error);
    parts = chunk(kindAssets.rows.map((a) => a.id));
  }
  let rows: ExposureDbRow[] = [];
  for (const assetIds of parts) {
    const { data, error } = await newest(assetIds);
    if (error) return failed(error);
    rows.push(...((data ?? []) as ExposureDbRow[]));
  }
  // Each part is the newest of its own assets, so the newest of them all are among these.
  if (parts.length > 1) rows = rows.sort(newestFirst).slice(0, limit + 1);
  const page = rows.slice(0, limit);
  const assetIds = [...new Set(page.map((r) => r.asset_id))];
  const assets = new Map<string, { kind: AssetKind; label: string }>();
  if (assetIds.length > 0) {
    const { data: aData, error: aError } = await supabase.from("threat_assets").select("id, kind, label").eq("owner", ownerId).in("id", assetIds);
    if (aError) return { ok: false, status: 500, error: aError.message };
    for (const a of (aData ?? []) as Array<{ id: string; kind: AssetKind; label: string }>) assets.set(a.id, { kind: a.kind, label: a.label });
  }
  const last = page[page.length - 1];
  return { ok: true, exposures: page.map((r) => toExposureView(r, assets.get(r.asset_id))), nextCursor: rows.length > limit && last ? encodeCursor(last) : null };
}
