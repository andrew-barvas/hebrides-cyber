// Exposures across every threat (docs/THREAT-WATCH.md §3.8, §7.2): the read
// behind /dashboard/threats/exposures, a saved view and
// GET /api/v1/threats/exposures. Each parses its filters with filters.ts and
// calls this, so all three answer alike. The filtering, sorting and paging
// are SQL's (threat_exposure_page(), migration 101).
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "../dbErrors";
import type { FindingStatus } from "../findingStatus";
import type { Criticality, Environment } from "../targetCriticality";
import type { ThreatSeverity } from "./catalogue";
import { toExposureView, type ExposureDbRow, type ExposureView } from "./exposures";
import { EXPOSURE_SORTS, exposureWorkStatus, toSqlFilters, workStatusLabel, type ExposureFilterSet, type ExposureGroup, type ExposureSort } from "./filters";
import type { AssetKind } from "./reasons";
import { DEADLINE_STATUSES } from "./transitions";

export const LIST_PAGE_MAX = 100;

export type TagView = { id: string; name: string };

export type ListedExposure = ExposureView & {
  threat: { slug: string; name: string; severity: ThreatSeverity; kev: boolean; epss: number | null };
  assetId: string;
  priority: { score: number; reason: string };
  /** The finding workflow's word for where it stands; statusLabel is the exact one. */
  workStatus: FindingStatus | null;
  workStatusLabel: string | null;
  mitigated: boolean;
  /** Someone asked to accept the risk and nobody has decided. */
  awaitingApproval: boolean;
  assignee: string | null;
  /** Null when nothing is running: closed, or the risk is accepted. */
  dueAt: string | null;
  overdue: boolean;
  context: { criticality: Criticality; environment: Environment | null; tags: TagView[] };
};

type PageRow = ExposureDbRow & {
  sort_key: string | null;
  threat_slug: string;
  threat_name: string;
  threat_severity: ThreatSeverity;
  threat_kev: boolean;
  threat_epss: number | string | null;
  asset_kind: AssetKind;
  asset_label: string;
  criticality: Criticality;
  environment: Environment | null;
  tags: TagView[] | null;
  mitigated: boolean;
  assignee: string | null;
  priority: number;
  priority_reason: string;
  due_at: string | null;
};

export function toListedExposure(row: PageRow, now: Date): ListedExposure {
  const work = exposureWorkStatus(row.status, row.mitigated);
  const running = row.status !== null && DEADLINE_STATUSES.includes(row.status);
  return {
    ...toExposureView(row, { kind: row.asset_kind, label: row.asset_label }),
    threat: { slug: row.threat_slug, name: row.threat_name, severity: row.threat_severity, kev: row.threat_kev, epss: row.threat_epss === null ? null : Number(row.threat_epss) },
    assetId: row.asset_id,
    priority: { score: row.priority, reason: row.priority_reason },
    workStatus: work,
    workStatusLabel: work ? workStatusLabel(work) : null,
    mitigated: row.mitigated,
    awaitingApproval: row.status === "risk_requested",
    assignee: row.assignee,
    dueAt: running ? row.due_at : null,
    overdue: running && row.due_at !== null && Date.parse(row.due_at) < now.getTime(),
    context: { criticality: row.criticality, environment: row.environment, tags: row.tags ?? [] },
  };
}

// ---- Cursor -------------------------------------------------------------------------------------

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export type ListCursor = { k: string | null; id: string };

export const encodeListCursor = (sort: ExposureSort, c: ListCursor): string => Buffer.from(JSON.stringify([sort, c.k, c.id]), "utf8").toString("base64url");

/** Null unless we could have issued it for this sort: its key is cast in SQL, so it is checked first. */
export function decodeListCursor(raw: string, sort: ExposureSort): ListCursor | null {
  if (!/^[A-Za-z0-9_-]{1,1200}$/.test(raw)) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(Buffer.from(raw, "base64url").toString("utf8"));
  } catch {
    return null;
  }
  if (!Array.isArray(parsed) || parsed.length !== 3) return null;
  const [s, k, id] = parsed as unknown[];
  if (!(EXPOSURE_SORTS as readonly unknown[]).includes(s) || s !== sort || typeof id !== "string" || !UUID_RE.test(id)) return null;
  if (k === null) return sort === "due" ? { k, id } : null;
  if (typeof k !== "string") return null;
  if (sort === "priority") return /^\d{1,3}$/.test(k) && Number(k) <= 100 ? { k, id } : null;
  if (sort === "asset") return k.length <= 200 && !k.includes("\u0000") ? { k, id } : null;
  return /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?([+-]\d{2}:\d{2}|Z)$/.test(k) && !Number.isNaN(Date.parse(k)) ? { k, id } : null;
}

// ---- Reads ----------------------------------------------------------------------------------------

export type ListFailure = { ok: false; status: 400 | 500 | 503; error: string };
const NOT_READY = "The exposures list isn't available on this server yet.";
const dbFailure = (error: { message: string; code?: string }): ListFailure =>
  // PGRST202: PostgREST doesn't know the function yet.
  isMissingSchemaError(error) || error.code === "PGRST202" || error.code === "42883" ? { ok: false, status: 503, error: NOT_READY } : { ok: false, status: 500, error: error.message };

/** Whose exposures, and who "me" is. */
export type ListScope = { ownerId: string; viewerId: string; now?: Date };

export async function loadExposureList(
  supabase: SupabaseClient,
  scope: ListScope,
  input: { filters: ExposureFilterSet; sort: ExposureSort; cursor?: string | null; limit?: number }
): Promise<{ ok: true; exposures: ListedExposure[]; nextCursor: string | null } | ListFailure> {
  const now = scope.now ?? new Date();
  const limit = Math.max(1, Math.min(LIST_PAGE_MAX, Math.floor(input.limit ?? 50)));
  let after: ListCursor | null = null;
  if (input.cursor) {
    after = decodeListCursor(input.cursor, input.sort);
    if (!after) return { ok: false, status: 400, error: "That page link isn't valid. Reload the page." };
  }
  const { data, error } = await supabase.rpc("threat_exposure_page", {
    p_owner: scope.ownerId,
    p_filters: toSqlFilters(input.filters, scope.viewerId),
    p_now: now.toISOString(),
    p_sort: input.sort,
    p_after: after,
    p_limit: limit + 1,
  });
  if (error) return dbFailure(error);
  const rows = (data ?? []) as PageRow[];
  const page = rows.slice(0, limit);
  const last = page[page.length - 1];
  return {
    ok: true,
    exposures: page.map((r) => toListedExposure(r, now)),
    nextCursor: rows.length > limit && last ? encodeListCursor(input.sort, { k: last.sort_key, id: last.id }) : null,
  };
}

export type GroupCount = { key: string | null; label: string | null; total: number; exposed: number; possibly: number; overdue: number; topPriority: number };

/** Counts under each heading, the one with the most urgent item first. At most 200 headings. */
export async function loadExposureGroups(supabase: SupabaseClient, scope: ListScope, filters: ExposureFilterSet, group: ExposureGroup | "none"): Promise<{ ok: true; groups: GroupCount[] } | ListFailure> {
  const { data, error } = await supabase.rpc("threat_exposure_groups", { p_owner: scope.ownerId, p_filters: toSqlFilters(filters, scope.viewerId), p_now: (scope.now ?? new Date()).toISOString(), p_group: group });
  if (error) return dbFailure(error);
  type Row = { group_key: string | null; group_label: string | null; total: number; exposed: number; possibly: number; overdue: number; top_priority: number };
  return {
    ok: true,
    groups: ((data ?? []) as Row[]).map((r) => ({ key: r.group_key, label: r.group_label, total: Number(r.total), exposed: Number(r.exposed), possibly: Number(r.possibly), overdue: Number(r.overdue), topPriority: r.top_priority })),
  };
}

/** How many match. Null when it couldn't be counted: the page then leaves the number out. */
export async function countExposures(supabase: SupabaseClient, scope: ListScope, filters: ExposureFilterSet): Promise<number | null> {
  const r = await loadExposureGroups(supabase, scope, filters, "none");
  return r.ok ? r.groups[0]?.total ?? 0 : null;
}
