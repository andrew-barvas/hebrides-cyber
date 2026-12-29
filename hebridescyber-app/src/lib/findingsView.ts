// Cross-site findings view (E-74): every open finding across all of an
// owner's sites in one list, filterable and groupable by check, with the
// customer's triage decisions applied.
//
// Sources, joined per (host, checkId):
//   - finding_lifecycle (043): which findings are open (resolved_at null),
//     when first seen, severity and title. This is the authority on "open".
//   - the latest completed scan of that host: the finding's detail and its
//     threat intelligence (KEV / EPSS). Enrichment only — a finding the
//     latest scan doesn't carry (an on-demand passive scan after a full one
//     doesn't re-detect active-tool findings) stays listed from its lifecycle
//     row, just without detail.
//   - finding_triage (046) through findingTriage.ts, so only *active* triage
//     counts and an expired snooze puts the finding straight back in the list.
//
// Everything above the loader is pure and takes a fixed `now`, so one
// response can't disagree with itself and the logic is unit-testable without
// Supabase. The loader is the only I/O; before migration 043 it reports
// `available: false`, before 046 triage is simply absent (`triageAvailable:
// false`). A failed triage read is an error, never "nothing triaged" — that
// would show accepted findings as open (same rule as the SLA API).
import type { SupabaseClient } from "@supabase/supabase-js";
import { csvCell } from "./csv";
import type { FindingExploitability } from "./exploitability/types";
import { hasProAccess, planGate } from "./planAccess";
import { isMissingSchemaError } from "./dbErrors";
import { assignmentKey, buildAssignmentIndex, loadAssignees, loadAssignments } from "./findingAssignments";
import { buildTriageIndex, loadTriageForOwner, TRIAGE_STATES, type TriageIndex, type TriageState } from "./findingTriage";
import { findingCheckIds } from "./findingConsolidation";
import { SEARCH_MAX } from "./findingViewSpec";
import { hostOf } from "./findingLifecycle";
import { recheckBy, type RecheckBy } from "./findingRetest";
import { readAllRows } from "./pagedRead";
import { WORK_STATUSES, effectiveStatus, type FindingStatus, type WorkStatus } from "./findingStatus";
import { buildWorkStatusIndex, loadWorkStatuses, type WorkStatusIndex } from "./findingWork";
import { DEFAULT_SLA_POLICY, policyFromRow, slaItem, type LifecycleRow, type SlaPolicy, type SlaPolicyRow, type SlaState } from "./slaMonitoring";

export const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
export type FindingSeverity = (typeof SEVERITIES)[number];

const SEVERITY_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const DAY_MS = 24 * 60 * 60 * 1000;

/** Most lifecycle rows one request will read — keeps a pathological account bounded. */
export const MAX_OPEN_ROWS = 5000;
export const DEFAULT_PAGE_SIZE = 50;
export const MAX_PAGE_SIZE = 100;
/** Detail text kept per finding in the response. */
const DETAIL_MAX = 500;

export type FindingRowTriage = { state: TriageState; reason: string; expiresAt: string | null };

export type FindingRow = {
  /** `${host} ${checkId}` — unique per finding, stable across requests. */
  key: string;
  host: string;
  checkId: string;
  /** checkId up to its first ":" — "headers.hsts-missing", "script-inventory.unreviewed". */
  checkBase: string;
  /** First dotted segment of the checkId: "headers", "dns", "sast"… */
  category: string;
  severity: FindingSeverity;
  title: string;
  detail: string | null;
  firstSeenAt: string;
  ageDays: number;
  slaState: SlaState | null;
  slaDueAt: string | null;
  knownExploited: boolean;
  ransomware: boolean;
  epss: number | null;
  /** Highest CVSS base score of the finding's CVE(s), when the scan recorded one. */
  cvssScore: number | null;
  cveIds: string[];
  /** The site's latest report, for linking to it. */
  scanId: string | null;
  /** The scan that last saw it, which is what a recheck starts from: a later one may not have looked. */
  seenScanId?: string | null;
  recheckBy?: RecheckBy;
  triage: FindingRowTriage | null;
  /** Who it's assigned to (migration 078); absent or null = nobody. */
  assignee?: { id: string; email: string | null } | null;
  /** Null = not assessed, or not on a Pro-and-up plan — never "not exploitable". */
  exploitabilityAssessment: FindingExploitability | null;
  /** "base", or the normalised key of the extended tool that produced it (findingLifecycle.ts's findingSource). */
  source?: string;
  /** Where it stands (findingStatus.ts): triage, else work status, else "open". */
  status?: FindingStatus;
  /** When that status was set; null for "open". */
  statusSince?: string | null;
  /** A scan that started after the work status was set still saw it. */
  stillDetected?: boolean;
};

export type LifecycleOpenRow = LifecycleRow & { last_scan_id?: string | null; source?: string | null };

export type ScanFinding = {
  checkId?: string;
  severity?: string;
  title?: string;
  detail?: string;
  corroboratedBy?: Array<{ checkId: string }>;
  cveIds?: string[];
  cvssScore?: number;
  threatIntel?: { knownExploited?: boolean; ransomware?: boolean; epss?: number };
  exploitabilityAssessment?: FindingExploitability;
};

/** `score` is that scan's stored score (null when it has none); the weekly email's rating line reads it. */
export type HostDetail = { scanId: string; findings: ScanFinding[]; score?: number | null };

export function checkBaseOf(checkId: string): string {
  return checkId.split(":")[0];
}

export function categoryOfCheck(checkId: string): string {
  return checkBaseOf(checkId).split(".")[0] || "other";
}

function normaliseSeverity(value: string): FindingSeverity {
  return (SEVERITIES as readonly string[]).includes(value) ? (value as FindingSeverity) : "info";
}

/**
 * One row per open lifecycle row. `detailByHost` is the latest completed
 * scan's findings per host (may be missing for a host); `triage` is built
 * with the same `now`. `policy` null = SLA tracking not available to this
 * account, so no SLA state is attached. `showExploitability` false leaves every
 * row's exploitability null: the account isn't on a plan that includes it.
 */
export function buildFindingRows(
  lifecycle: LifecycleOpenRow[],
  detailByHost: ReadonlyMap<string, HostDetail>,
  triage: TriageIndex,
  policy: SlaPolicy | null,
  now: Date,
  showExploitability = false,
  work: WorkStatusIndex = buildWorkStatusIndex([])
): FindingRow[] {
  const detailIndex = new Map<string, Map<string, ScanFinding>>();
  for (const [host, detail] of detailByHost) {
    const byId = new Map<string, ScanFinding>();
    for (const f of detail.findings) if (f.checkId && !byId.has(f.checkId)) byId.set(f.checkId, f);
    detailIndex.set(host, byId);
  }

  const rows: FindingRow[] = [];
  for (const row of lifecycle) {
    if (row.resolved_at) continue;
    const host = row.target_host.toLowerCase();
    const found = detailIndex.get(host)?.get(row.check_id);
    const active = triage.get(host, row.check_id);
    const sla = policy ? slaItem(row, policy, now) : null;
    const firstSeen = Date.parse(row.first_seen_at);
    const intel = found?.threatIntel;
    const status = effectiveStatus(
      { lifecycle: { resolved_at: null, last_seen_at: row.last_seen_at ?? null }, triage: active ?? null, work: work.get(host, row.check_id) ?? null },
      now
    );
    rows.push({
      key: `${host} ${row.check_id}`,
      host,
      checkId: row.check_id,
      checkBase: checkBaseOf(row.check_id),
      category: categoryOfCheck(row.check_id),
      severity: normaliseSeverity(row.severity),
      title: row.title,
      detail: found?.detail ? found.detail.slice(0, DETAIL_MAX) : null,
      firstSeenAt: row.first_seen_at,
      ageDays: Number.isNaN(firstSeen) ? 0 : Math.max(0, Math.floor((now.getTime() - firstSeen) / DAY_MS)),
      slaState: sla?.state ?? null,
      slaDueAt: sla?.dueAt ?? null,
      knownExploited: intel?.knownExploited === true,
      ransomware: intel?.ransomware === true,
      epss: typeof intel?.epss === "number" ? intel.epss : null,
      cvssScore: typeof found?.cvssScore === "number" && Number.isFinite(found.cvssScore) ? found.cvssScore : null,
      cveIds: Array.isArray(found?.cveIds) ? found.cveIds.filter((c) => typeof c === "string") : [],
      scanId: detailByHost.get(host)?.scanId ?? row.last_scan_id ?? null,
      seenScanId: row.last_scan_id ?? detailByHost.get(host)?.scanId ?? null,
      recheckBy: recheckBy(findingCheckIds({ checkId: row.check_id, corroboratedBy: found?.corroboratedBy })),
      triage: active ? { state: active.state, reason: active.reason, expiresAt: active.expires_at } : null,
      // A false positive gets no rating, including one marked since the scan ran.
      exploitabilityAssessment: showExploitability && active?.state !== "false_positive" ? (found?.exploitabilityAssessment ?? null) : null,
      ...(row.source ? { source: row.source } : {}),
      status: status.status,
      statusSince: status.since,
      stillDetected: status.stillDetected,
    });
  }
  return rows;
}

// ---------------------------------------------------------------------------
// Filters
// ---------------------------------------------------------------------------

export type TriageFilter = "open" | "triaged" | "all" | TriageState;
export const TRIAGE_FILTERS: readonly TriageFilter[] = ["open", "triaged", "all", ...TRIAGE_STATES];

export type FindingFilters = {
  site: string | null;
  severities: FindingSeverity[];
  /** Only findings on a CISA-KEV-listed CVE. */
  kev: boolean;
  /** Only findings with an EPSS score at or above this (0–1). */
  epssMin: number | null;
  category: string | null;
  /** "open" (default) = no active triage. */
  triage: TriageFilter;
  sla: SlaState | null;
  minAgeDays: number | null;
  /** "unassigned", or an assignee's user id. */
  assignee?: string | null;
  /** "open" (no status at all) or a work status (findingStatus.ts). */
  status?: StatusFilter | null;
  /** Words that must all appear in its title, detail, site, check or CVE numbers. */
  search?: string;
};

export type StatusFilter = "open" | WorkStatus;
export const STATUS_FILTERS: readonly StatusFilter[] = ["open", ...WORK_STATUSES];

export const DEFAULT_FILTERS: FindingFilters = {
  site: null,
  severities: [],
  kev: false,
  epssMin: null,
  category: null,
  triage: "open",
  sla: null,
  minAgeDays: null,
};

export function applyFilters(rows: FindingRow[], f: FindingFilters): FindingRow[] {
  const words = (f.search ?? "").toLowerCase().split(/\s+/).filter(Boolean);
  return rows.filter((r) => {
    if (words.length > 0) {
      const text = [r.title, r.detail ?? "", r.host, r.checkId, ...r.cveIds].join("\n").toLowerCase();
      if (!words.every((w) => text.includes(w))) return false;
    }
    if (f.site && r.host !== f.site) return false;
    if (f.severities.length > 0 && !f.severities.includes(r.severity)) return false;
    if (f.kev && !r.knownExploited) return false;
    if (f.epssMin !== null && (r.epss === null || r.epss < f.epssMin)) return false;
    if (f.category && r.category !== f.category) return false;
    if (f.sla && r.slaState !== f.sla) return false;
    if (f.minAgeDays !== null && r.ageDays < f.minAgeDays) return false;
    if (f.assignee === "unassigned" && r.assignee) return false;
    if (f.assignee && f.assignee !== "unassigned" && r.assignee?.id !== f.assignee) return false;
    if (f.status && (r.status ?? "open") !== f.status) return false;
    switch (f.triage) {
      case "open":
        return r.triage === null;
      case "triaged":
        return r.triage !== null;
      case "all":
        return true;
      default:
        return r.triage?.state === f.triage;
    }
  });
}

type RawQuery = Record<string, string | string[] | undefined>;

function first(query: RawQuery, name: string): string | undefined {
  const v = query[name];
  const s = Array.isArray(v) ? v[0] : v;
  return s === undefined || s === "" ? undefined : s;
}

function positiveInt(value: string | undefined, max: number): number | null {
  if (value === undefined || !/^\d+$/.test(value)) return null;
  return Math.min(Number(value), max);
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
function parseAssigneeFilter(value: string | undefined): string | null {
  if (value === "unassigned") return value;
  return value && UUID.test(value) ? value.toLowerCase() : null;
}

export type FindingsQuery = {
  filters: FindingFilters;
  /** "priority" = the estate "fix this first" rank (estatePriority.ts). */
  sort: "severity" | "priority";
  view: "grouped" | "rows";
  page: number;
  pageSize: number;
  format: "json" | "csv";
};

/** Unknown or malformed values fall back to the default rather than erroring —
 *  a stale bookmark should still load a page. */
export function parseFindingsQuery(query: RawQuery): FindingsQuery {
  const severities = (first(query, "severity") ?? "")
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter((s): s is FindingSeverity => (SEVERITIES as readonly string[]).includes(s));
  const epss = first(query, "epssMin");
  const epssNumber = epss !== undefined ? Number(epss) : NaN;
  const triage = first(query, "triage");
  const sla = first(query, "sla");
  const status = first(query, "status");
  const pageSize = positiveInt(first(query, "pageSize"), MAX_PAGE_SIZE);
  const search = (first(query, "q") ?? "").trim().replace(/\s+/g, " ").slice(0, SEARCH_MAX);
  return {
    filters: {
      site: first(query, "site")?.trim().toLowerCase() ?? null,
      severities: [...new Set(severities)],
      kev: ["1", "true"].includes(first(query, "kev") ?? ""),
      epssMin: Number.isFinite(epssNumber) && epssNumber >= 0 && epssNumber <= 1 ? epssNumber : null,
      category: first(query, "category")?.trim().toLowerCase() ?? null,
      triage: TRIAGE_FILTERS.includes(triage as TriageFilter) ? (triage as TriageFilter) : "open",
      sla: sla === "breached" || sla === "due_soon" || sla === "on_track" ? sla : null,
      minAgeDays: positiveInt(first(query, "minAgeDays"), 3650),
      ...(parseAssigneeFilter(first(query, "assignee")) ? { assignee: parseAssigneeFilter(first(query, "assignee")) } : {}),
      ...(STATUS_FILTERS.includes(status as StatusFilter) ? { status: status as StatusFilter } : {}),
      ...(search ? { search } : {}),
    },
    sort: first(query, "sort") === "priority" ? "priority" : "severity",
    // A ranked list is a list of rows, so priority defaults to them.
    view: (first(query, "view") ?? (first(query, "sort") === "priority" ? "rows" : undefined)) === "rows" ? "rows" : "grouped",
    page: Math.max(1, positiveInt(first(query, "page"), 1_000_000) ?? 1),
    pageSize: pageSize && pageSize > 0 ? pageSize : DEFAULT_PAGE_SIZE,
    format: first(query, "format") === "csv" ? "csv" : "json",
  };
}

// ---------------------------------------------------------------------------
// Sorting, grouping, paging
// ---------------------------------------------------------------------------

/** Most severe first, known-exploited and higher EPSS first within a severity,
 *  then longest open. Mirrors how the scan report orders findings. */
export function compareFindings(a: FindingRow, b: FindingRow): number {
  return (
    (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9) ||
    Number(b.knownExploited) - Number(a.knownExploited) ||
    (b.epss ?? -1) - (a.epss ?? -1) ||
    b.ageDays - a.ageDays ||
    a.host.localeCompare(b.host) ||
    a.checkId.localeCompare(b.checkId)
  );
}

export type FindingGroup = {
  /** The shared checkId base — the group's identity. */
  key: string;
  label: string;
  category: string;
  severity: FindingSeverity;
  count: number;
  siteCount: number;
  sites: string[];
  knownExploited: boolean;
  maxEpss: number | null;
  /** The highest-scoring assessed row's rating; null when none is assessed. */
  topExploitability: FindingExploitability | null;
  oldestFirstSeenAt: string;
  rows: FindingRow[];
};

/** "headers.hsts-missing" → "Headers hsts missing". */
export function humaniseCheckBase(base: string): string {
  const text = base.replace(/[._-]+/g, " ").trim();
  return text ? text.charAt(0).toUpperCase() + text.slice(1) : base;
}

function groupLabel(base: string, rows: FindingRow[]): string {
  const titles = new Set(rows.map((r) => r.title));
  // Titles often embed a count or key ("Missing recommended headers (3)"), so
  // a group whose rows disagree is named from its check id instead.
  return titles.size === 1 ? rows[0].title : humaniseCheckBase(base);
}

/** One group per checkId base ("missing HSTS on 7 sites"), most urgent first. */
export function groupFindings(rows: FindingRow[]): FindingGroup[] {
  const byBase = new Map<string, FindingRow[]>();
  for (const r of rows) {
    const list = byBase.get(r.checkBase);
    if (list) list.push(r);
    else byBase.set(r.checkBase, [r]);
  }
  const groups: FindingGroup[] = [];
  for (const [key, list] of byBase) {
    const sorted = [...list].sort(compareFindings);
    const sites = [...new Set(sorted.map((r) => r.host))].sort();
    const epss = sorted.map((r) => r.epss).filter((e): e is number => e !== null);
    groups.push({
      key,
      label: groupLabel(key, sorted),
      category: sorted[0].category,
      severity: sorted[0].severity,
      count: sorted.length,
      siteCount: sites.length,
      sites,
      knownExploited: sorted.some((r) => r.knownExploited),
      maxEpss: epss.length > 0 ? Math.max(...epss) : null,
      topExploitability: sorted.reduce<FindingExploitability | null>((top, r) => (r.exploitabilityAssessment && (!top || r.exploitabilityAssessment.score > top.score) ? r.exploitabilityAssessment : top), null),
      oldestFirstSeenAt: sorted.reduce((a, r) => (r.firstSeenAt < a ? r.firstSeenAt : a), sorted[0].firstSeenAt),
      rows: sorted,
    });
  }
  return groups.sort(
    (a, b) =>
      (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9) ||
      Number(b.knownExploited) - Number(a.knownExploited) ||
      b.siteCount - a.siteCount ||
      b.count - a.count ||
      a.key.localeCompare(b.key)
  );
}

export type Page<T> = { items: T[]; page: number; pageSize: number; total: number; pageCount: number };

/** A page past the end is clamped to the last page, so a filter that shrinks
 *  the list never leaves the caller on an empty one. */
export function paginate<T>(items: T[], page: number, pageSize: number): Page<T> {
  const size = Math.min(Math.max(1, Math.floor(pageSize)), MAX_PAGE_SIZE);
  const pageCount = Math.max(1, Math.ceil(items.length / size));
  const current = Math.min(Math.max(1, Math.floor(page)), pageCount);
  return { items: items.slice((current - 1) * size, current * size), page: current, pageSize: size, total: items.length, pageCount };
}

export type Facets = {
  sites: Array<{ value: string; count: number }>;
  categories: Array<{ value: string; count: number }>;
  severities: Record<FindingSeverity, number>;
  knownExploited: number;
};

/** What the filter bar offers, counted over the rows before any filter. */
export function buildFacets(rows: FindingRow[]): Facets {
  const sites = new Map<string, number>();
  const categories = new Map<string, number>();
  const severities: Record<FindingSeverity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  let knownExploited = 0;
  for (const r of rows) {
    if (r.triage) continue;
    sites.set(r.host, (sites.get(r.host) ?? 0) + 1);
    categories.set(r.category, (categories.get(r.category) ?? 0) + 1);
    severities[r.severity] += 1;
    if (r.knownExploited) knownExploited += 1;
  }
  const list = (m: Map<string, number>) =>
    [...m.entries()].map(([value, count]) => ({ value, count })).sort((a, b) => a.value.localeCompare(b.value));
  return { sites: list(sites), categories: list(categories), severities, knownExploited };
}

// ---------------------------------------------------------------------------
// CSV
// ---------------------------------------------------------------------------

export const CSV_HEADER = [
  "site",
  "severity",
  "title",
  "check_id",
  "category",
  "first_seen",
  "age_days",
  "sla_state",
  "sla_due",
  "known_exploited",
  "epss",
  "cves",
  "triage_state",
  "triage_reason",
  "triage_expires",
  "status",
] as const;

/** Leading columns when the rows are the estate priority rank (sort=priority). */
export const PRIORITY_CSV_HEADER = ["priority_rank", "priority_score", "priority_reason"] as const;

type CsvRow = FindingRow & { priority?: { rank: number; score: number; reason: string } };

/** One CSV, header included. Every cell goes through csvCell, so text that
 *  came from a scanned site (titles quote headers, paths, hostnames) can't run
 *  as a spreadsheet formula. Lines end CRLF (RFC 4180). With `priority`, each
 *  row leads with its estate rank, score and reason. */
export function findingsToCsv(rows: CsvRow[], opts: { priority?: boolean } = {}): string {
  const lines = [[...(opts.priority ? PRIORITY_CSV_HEADER : []), ...CSV_HEADER].join(",")];
  for (const r of rows) {
    const lead = opts.priority ? [String(r.priority?.rank ?? ""), String(r.priority?.score ?? ""), r.priority?.reason ?? ""] : [];
    lines.push(
      [
        ...lead,
        r.host,
        r.severity,
        r.title,
        r.checkId,
        r.category,
        r.firstSeenAt,
        String(r.ageDays),
        r.slaState ?? "",
        r.slaDueAt ?? "",
        r.knownExploited ? "yes" : "no",
        r.epss === null ? "" : String(r.epss),
        r.cveIds.join(" "),
        r.triage?.state ?? "",
        r.triage?.reason ?? "",
        r.triage?.expiresAt ?? "",
        r.status ?? "open",
      ]
        .map(csvCell)
        .join(",")
    );
  }
  return `${lines.join("\r\n")}\r\n`;
}

// ---------------------------------------------------------------------------
// Loader (the only I/O)
// ---------------------------------------------------------------------------

export type FindingsViewData = {
  /** False before migration 043 (no finding_lifecycle). */
  available: boolean;
  /** False before migration 046. */
  triageAvailable: boolean;
  /** False before migration 091: no work statuses, and none can be set. */
  workAvailable?: boolean;
  slaEnabled: boolean;
  /** True when the plan or the deadline policy couldn't be read, so nothing here says what is overdue. */
  deadlinesUnread?: boolean;
  /** False if the latest scans' detail couldn't be read: rows then lack KEV/EPSS/detail. */
  detailComplete: boolean;
  truncated: boolean;
  rows: FindingRow[];
  /** Each host's latest completed scan, for estatePriority's host signals. */
  detailByHost: Map<string, HostDetail>;
};

const LIFECYCLE_SELECT = "id, target_host, check_id, severity, title, first_seen_at, last_seen_at, resolved_at, last_scan_id, source";

/** The latest completed scan's findings per host (only for `hosts`). Null on
 *  any failure — detail is enrichment, so the caller degrades. */
async function loadLatestDetail(
  supabaseAdmin: SupabaseClient,
  ownerId: string,
  hosts: Set<string>
): Promise<Map<string, HostDetail> | null> {
  if (hosts.size === 0) return new Map();
  const { data: scans, error } = await supabaseAdmin
    .from("scans")
    .select("id, target_url, created_at")
    .eq("owner", ownerId)
    .eq("status", "completed")
    .order("created_at", { ascending: false })
    .limit(500);
  if (error) return null;

  const latest = new Map<string, string>();
  for (const s of (scans ?? []) as Array<{ id: string; target_url: string }>) {
    const host = hostOf(s.target_url);
    if (host && hosts.has(host) && !latest.has(host)) latest.set(host, s.id);
  }
  if (latest.size === 0) return new Map();

  const ids = [...latest.values()];
  const { data: results, error: resultsError } = await supabaseAdmin
    .from("scan_results")
    .select("scan_id, score, findings:results->findings")
    .in("scan_id", ids);
  if (resultsError) return null;

  const byScan = new Map<string, { findings: ScanFinding[]; score: number | null }>();
  for (const r of (results ?? []) as Array<{ scan_id: string; score?: unknown; findings: unknown }>) {
    byScan.set(r.scan_id, {
      findings: Array.isArray(r.findings) ? (r.findings as ScanFinding[]) : [],
      score: typeof r.score === "number" && Number.isFinite(r.score) ? r.score : null,
    });
  }
  const detail = new Map<string, HostDetail>();
  for (const [host, scanId] of latest) {
    const result = byScan.get(scanId);
    if (result) detail.set(host, { scanId, findings: result.findings, score: result.score });
  }
  return detail;
}

export type FindingsViewResult = { ok: true; data: FindingsViewData } | { ok: false; error: string };

export async function loadFindingsView(supabaseAdmin: SupabaseClient, ownerId: string, now: Date = new Date()): Promise<FindingsViewResult> {
  const empty = (available: boolean): FindingsViewResult => ({
    ok: true,
    data: { available, triageAvailable: false, slaEnabled: false, detailComplete: true, truncated: false, rows: [], detailByHost: new Map() },
  });

  const [open, triage, slaGate, exploitabilityAccess, assignments, assignees, work] = await Promise.all([
    readAllRows<LifecycleOpenRow>(() => supabaseAdmin.from("finding_lifecycle").select(LIFECYCLE_SELECT).eq("owner", ownerId).is("resolved_at", null)),
    loadTriageForOwner(supabaseAdmin, ownerId),
    planGate(supabaseAdmin, ownerId, "agency").catch(() => "error" as const),
    hasProAccess(supabaseAdmin, ownerId).catch(() => false),
    loadAssignments(supabaseAdmin, ownerId),
    loadAssignees(supabaseAdmin, ownerId),
    loadWorkStatuses(supabaseAdmin, ownerId),
  ]);

  if (!open.ok) {
    if (isMissingSchemaError(open.error)) return empty(false);
    return { ok: false, error: "Could not load findings" };
  }
  if (triage.error) return { ok: false, error: "Could not load findings" };
  // Same rule as triage: a failed read must not show worked-on findings as open.
  if (work.error) return { ok: false, error: "Could not load findings" };
  // A failed assignment read shows nobody as assigned rather than failing the list.
  const assignmentIndex = !assignments.error && assignees.ok ? buildAssignmentIndex(assignments.rows, assignees.assignees) : new Map();

  // Oldest first. When there are too many to show, the least severe are the ones left out.
  const all = open.rows.sort((a, b) => a.first_seen_at.localeCompare(b.first_seen_at));
  const truncated = all.length > MAX_OPEN_ROWS;
  const lifecycle = truncated ? all.sort((a, b) => (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9)).slice(0, MAX_OPEN_ROWS) : all;

  let policy: SlaPolicy | null = null;
  let deadlinesUnread = slaGate === "error";
  if (slaGate === "ok") {
    const { data, error } = await supabaseAdmin
      .from("sla_policies")
      .select("critical_days, high_days, medium_days, low_days, warn_days, alerts_enabled")
      .eq("owner", ownerId)
      .maybeSingle();
    // The default deadlines would be wrong for an account that set its own.
    if (error && !isMissingSchemaError(error)) deadlinesUnread = true;
    else policy = data ? policyFromRow(data as SlaPolicyRow) : DEFAULT_SLA_POLICY;
  }

  const detail = await loadLatestDetail(supabaseAdmin, ownerId, new Set(lifecycle.map((r) => r.target_host.toLowerCase())));
  const rows = buildFindingRows(lifecycle, detail ?? new Map(), buildTriageIndex(triage.rows, now), policy, now, exploitabilityAccess, buildWorkStatusIndex(work.rows)).map((r) => {
    const who = assignmentIndex.get(assignmentKey(r.host, r.checkId));
    return { ...r, assignee: who ? { id: who.id, email: who.email } : null };
  });
  return {
    ok: true,
    data: {
      available: true,
      triageAvailable: triage.available,
      workAvailable: work.available,
      slaEnabled: policy !== null,
      ...(deadlinesUnread && { deadlinesUnread }),
      detailComplete: detail !== null,
      truncated,
      rows,
      detailByHost: detail ?? new Map(),
    },
  };
}
