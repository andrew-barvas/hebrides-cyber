// What happens during an engagement (migration 111): the analyst's coverage
// checklist, the findings confirmed so far, and the log of what was run that the
// customer checks against their own monitoring. Database reads and writes only:
// nothing here sends traffic to a target or starts a scan.
//
// The customer's view (loadCustomerProgress) is built from an explicit list of
// columns and never includes a draft finding, a log entry not yet shared, or who
// on our side did what.
import type { SupabaseClient } from "@supabase/supabase-js";
import { cveIdsIn } from "./cveIds";
import { isMissingSchemaError } from "./dbErrors";
import { withTestCounts } from "./engagementChecklist";
import { loadChecklist } from "./engagementChecklistStore";
import { fullCoverage, readLists, type CoverageEntry, type CoverageListId, type CoverageRow } from "./engagementCoverage";
import { summariseDefence, type DefenceResponse, type DefenceSummary } from "./engagementDefence";
import { loadScreenshots, type Screenshot } from "./engagementScreenshots";
import { MAX_REPORT_ITEMS, draftReportItems, loadEngagementFindings, loadEngagementScans, type DraftEngagementItem } from "./engagementReports";
import type { EngagementRow } from "./engagements";
import { loadFindingThreats, type FindingThreat } from "./engagementThreats";
import type { FindingSeverity } from "./findingsView";
import { normaliseScopeHost } from "./exploitability/scope/scopeGuard";
import type { EngagementState } from "./exploitability/types";
import type { RuleOutReason } from "./ruleOut";
import { hideSecrets } from "./secretText";

/** A database read or write that either worked or says why it didn't. */
export type Loaded<T> = { ok: true; data: T } | { ok: false; error: { code?: string; message: string } };
type EngagementRef = Pick<EngagementRow, "id" | "owner" | "window_start" | "window_end">;

/** Most entries one engagement's findings list, or its test log, holds. */
export const MAX_ENTRIES = 500;
/** Imports stop here, so there is always room to add what was found by hand. */
export const MAX_IMPORTED = 400;
export const LIST_FULL = `This list holds ${MAX_ENTRIES} at most, and it's full.`;

export async function countEntries(admin: SupabaseClient, table: "engagement_findings" | "engagement_activity", engagementId: string): Promise<Loaded<number>> {
  const { data, error } = await admin.from(table).select("id").eq("engagement_id", engagementId).limit(MAX_ENTRIES);
  return error ? { ok: false, error } : { ok: true, data: (data ?? []).length };
}

const RECORDABLE: ReadonlySet<EngagementState> = new Set(["in_window", "reported", "aborted"]);

/** Findings and the test log can be written once testing could have started, until the engagement is closed. */
export function canRecordProgress(state: EngagementState): boolean {
  return RECORDABLE.has(state);
}

/** Why the record can't change in this state, or null when it can. */
export function whyNotRecordable(state: EngagementState): string | null {
  if (canRecordProgress(state)) return null;
  return state === "closed" ? "This engagement is closed, so its record can't change." : "Nothing has been tested yet: this can be recorded once the testing window is open.";
}

/** Why what the report covers can't change now, or null when it can. */
export async function whyReportFixed(admin: SupabaseClient, engagementId: string): Promise<Loaded<string | null>> {
  const report = await loadReportStatus(admin, engagementId);
  if (!report.ok) return report;
  if (report.data === "published") return { ok: true, data: "The report is published. Take it back to draft before changing what it covers." };
  return { ok: true, data: report.data === "acknowledged" ? "The customer has acknowledged the report, so what it covers can't change." : null };
}

export type LiveFinding = {
  id: string;
  source: "scan" | "manual" | "import";
  host: string;
  check_id: string;
  area: string | null;
  severity: FindingSeverity;
  cvss_vector: string | null;
  title: string;
  evidence: string;
  business_impact: string;
  remediation: string;
  attack_refs: Array<{ id: string; name: string }>;
  /** What ties it to Threat Watch (migration 196, engagementThreats.ts). */
  cve_ids: string[];
  status: "draft" | "confirmed" | "withdrawn" | "ruled_out";
  withdrawn_reason: string | null;
  scan_id: string | null;
  found_at: string;
  confirmed_at: string | null;
  updated_at: string;
  /** SHA-256 of the evidence (migration 121): now, when the customer was first shown it, and when it last changed after that. */
  evidence_sha256: string | null;
  evidence_shown_sha256: string | null;
  evidence_changed_at: string | null;
  /** Migration 213, read for us only. On a draft it is a suggestion, or with `rule_out_by`, waiting for a second admin. */
  rule_out_reason?: RuleOutReason | null;
  rule_out_note?: string;
  rule_out_suggested_by?: string | null;
  rule_out_by?: string | null;
  rule_out_at?: string | null;
  rule_out_agreed_by?: string | null;
  worst_severity?: FindingSeverity | null;
};

export type ActivityEntry = {
  id: string;
  host: string;
  area: string | null;
  kind: "automated" | "manual";
  description: string;
  source_ip: string | null;
  started_at: string;
  ended_at: string | null;
  shared_at: string | null;
  response: DefenceResponse | null;
  noticed_at: string | null;
  response_note: string;
  responded_at: string | null;
};

const FINDING_COLUMNS = "id, source, host, check_id, area, severity, cvss_vector, title, evidence, business_impact, remediation, attack_refs, cve_ids, status, withdrawn_reason, scan_id, found_at, confirmed_at, updated_at, evidence_sha256, evidence_shown_sha256, evidence_changed_at";
/** Never read for the customer. */
const RULE_OUT_COLUMNS = "rule_out_reason, rule_out_note, rule_out_suggested_by, rule_out_by, rule_out_at, rule_out_agreed_by, worst_severity";
const ACTIVITY_COLUMNS = "id, host, area, kind, description, source_ip, started_at, ended_at, shared_at, response, noticed_at, response_note, responded_at";
const SEVERITY_ORDER: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

/** The lists of test areas this engagement is measured against. Before migration 134 that is the web list. */
export async function loadCoverageLists(admin: SupabaseClient, engagementId: string): Promise<Loaded<CoverageListId[]>> {
  const { data, error } = await admin.from("engagements").select("coverage_lists").eq("id", engagementId).maybeSingle();
  if (error && !isMissingSchemaError(error)) return { ok: false, error };
  return { ok: true, data: readLists((data as { coverage_lists?: unknown } | null)?.coverage_lists) };
}

export async function loadCoverage(admin: SupabaseClient, engagementId: string): Promise<Loaded<CoverageEntry[]>> {
  const [lists, { data, error }] = await Promise.all([loadCoverageLists(admin, engagementId), admin.from("engagement_coverage").select("area, status, note").eq("engagement_id", engagementId)]);
  if (!lists.ok) return lists;
  if (error) return { ok: false, error };
  return { ok: true, data: fullCoverage((data ?? []) as CoverageRow[], lists.data) };
}

/** The areas with how many of each one's tests were done, for the customer. */
export async function loadCoverageWithTests(admin: SupabaseClient, engagementId: string): Promise<Loaded<CoverageEntry[]>> {
  const [coverage, checklist] = await Promise.all([loadCoverage(admin, engagementId), loadChecklist(admin, engagementId)]);
  if (!coverage.ok) return coverage;
  return checklist.ok ? { ok: true, data: withTestCounts(coverage.data, checklist.data) } : checklist;
}

/** What the database answers a change to the test areas while the report is published or being saved (migration 176). */
export const REPORT_BUSY = "The report is being saved, or was just published, so what it covers can't change. Reload and try again.";
export const isReportBusy = (error: { code?: string }): boolean => error.code === "55000";

/** Records who changed the lists too: they are part of the report (reportSignOff.ts). */
export async function saveCoverageLists(admin: SupabaseClient, engagementId: string, actorId: string, lists: readonly CoverageListId[]): Promise<Loaded<null>> {
  const { error } = await admin.rpc("set_coverage_lists", { p_engagement_id: engagementId, p_lists: lists, p_by: actorId });
  return error ? { ok: false, error } : { ok: true, data: null };
}

export async function saveCoverage(admin: SupabaseClient, engagementId: string, actorId: string, rows: readonly CoverageRow[]): Promise<Loaded<null>> {
  const now = new Date().toISOString();
  const { error } = await admin
    .from("engagement_coverage")
    .upsert(rows.map((r) => ({ engagement_id: engagementId, area: r.area, status: r.status, note: r.note, updated_by: actorId, updated_at: now })), { onConflict: "engagement_id,area" });
  return error ? { ok: false, error } : { ok: true, data: null };
}

/** Worst first, then by system. `customer` leaves out drafts. */
export async function loadLiveFindings(admin: SupabaseClient, engagementId: string, audience: "analyst" | "customer"): Promise<Loaded<LiveFinding[]>> {
  let query = admin.from("engagement_findings").select(audience === "analyst" ? `${FINDING_COLUMNS}, ${RULE_OUT_COLUMNS}` : FINDING_COLUMNS).eq("engagement_id", engagementId);
  if (audience === "customer") query = query.in("status", ["confirmed", "withdrawn"]);
  const { data, error } = await query.order("created_at", { ascending: true }).limit(MAX_ENTRIES);
  if (error) return { ok: false, error };
  const rows = (data ?? []) as unknown as LiveFinding[];
  return { ok: true, data: [...rows].sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] || a.host.localeCompare(b.host)) };
}

export async function loadActivity(admin: SupabaseClient, engagementId: string, audience: "analyst" | "customer"): Promise<Loaded<ActivityEntry[]>> {
  let query = admin.from("engagement_activity").select(ACTIVITY_COLUMNS).eq("engagement_id", engagementId);
  if (audience === "customer") query = query.not("shared_at", "is", null);
  const { data, error } = await query.order("started_at", { ascending: true }).limit(MAX_ENTRIES);
  if (error) return { ok: false, error };
  return { ok: true, data: (data ?? []) as unknown as ActivityEntry[] };
}

/** The status of the engagement's report, or null when none has been drafted. */
export async function loadReportStatus(admin: SupabaseClient, engagementId: string): Promise<Loaded<"draft" | "published" | "acknowledged" | null>> {
  const { data, error } = await admin.from("engagement_reports").select("status").eq("engagement_id", engagementId).maybeSingle();
  if (error) return { ok: false, error };
  return { ok: true, data: (data as { status: "draft" | "published" | "acknowledged" } | null)?.status ?? null };
}

/** Is it in scope now, or was it until it was taken out part-way (migration 174)? What was done before then can still be written up. */
export async function wasInScope(admin: SupabaseClient, engagementId: string, host: string): Promise<Loaded<boolean>> {
  const { data, error } = await admin.from("engagement_scope_hosts").select("included, taken_out_at").eq("engagement_id", engagementId).eq("host", host).is("removed_at", null).maybeSingle();
  if (error) return { ok: false, error };
  const row = data as { included: boolean; taken_out_at?: string | null } | null;
  return { ok: true, data: Boolean(row && (row.included || row.taken_out_at)) };
}

/**
 * Adds every finding from the window's scans that isn't already listed, as a
 * draft for the analyst to check. Findings already listed are left exactly as
 * they are, so importing again never undoes an edit. `leftOut` counts the ones
 * there was no room for, the least severe first.
 */
export async function importScanFindings(admin: SupabaseClient, engagement: EngagementRef, actorId: string): Promise<Loaded<{ added: number; leftOut: number }>> {
  const found = await loadEngagementFindings(admin, engagement);
  if (!found.ok) return { ok: false, error: { message: found.error } };
  const listed = await admin.from("engagement_findings").select("host, check_id").eq("engagement_id", engagement.id).limit(MAX_ENTRIES);
  if (listed.error) return { ok: false, error: listed.error };
  const have = ((listed.data ?? []) as Array<{ host: string; check_id: string }>).map((f) => `${f.host} ${f.check_id}`);
  const known = new Set(have);
  const fresh = found.findings.filter((f) => !known.has(`${f.host} ${f.checkId}`));
  const { items } = draftReportItems(fresh.slice(0, Math.max(0, MAX_IMPORTED - have.length)));
  const leftOut = fresh.length - items.length;
  if (items.length === 0) return { ok: true, data: { added: 0, leftOut } };
  const { data, error } = await admin
    .from("engagement_findings")
    .upsert(
      items.map((i) => ({
        engagement_id: engagement.id,
        owner: engagement.owner,
        source: "scan",
        host: i.host,
        check_id: i.check_id,
        severity: i.severity,
        title: i.title.slice(0, 300),
        evidence: i.evidence,
        remediation: i.remediation,
        attack_refs: i.attack_refs,
        cve_ids: cveIdsIn(i.check_id, i.title, i.evidence),
        scan_id: i.scan_id,
        found_at: i.found_at,
        created_by: actorId,
      })),
      { onConflict: "engagement_id,host,check_id", ignoreDuplicates: true },
    )
    .select("id");
  if (error) return { ok: false, error };
  return { ok: true, data: { added: data?.length ?? 0, leftOut } };
}

export type ToolFinding = { host: string; checkId: string; title: string; severity: FindingSeverity; cvssVector: string | null; evidence: string; remediation: string };
export type ToolImport = { added: number; alreadyListed: number; notInScope: number; leftOut: number };

/**
 * Adds what the analyst picked from another tool's results (src/lib/toolImport),
 * as drafts. The browser's preview isn't trusted: scope and secrets are checked
 * again. One already listed is left exactly as it is.
 */
export async function importToolFindings(admin: SupabaseClient, engagement: EngagementRef, actorId: string, items: readonly ToolFinding[]): Promise<Loaded<ToolImport>> {
  const [scope, listed] = await Promise.all([
    admin.from("engagement_scope_hosts").select("host, included, taken_out_at").eq("engagement_id", engagement.id).is("removed_at", null),
    admin.from("engagement_findings").select("host, check_id").eq("engagement_id", engagement.id).limit(MAX_ENTRIES),
  ]);
  if (scope.error) return { ok: false, error: scope.error };
  if (listed.error) return { ok: false, error: listed.error };
  const included = new Set(((scope.data ?? []) as Array<{ host: string; included: boolean; taken_out_at?: string | null }>).filter((s) => s.included || s.taken_out_at).map((s) => s.host));
  const have = ((listed.data ?? []) as Array<{ host: string; check_id: string }>).map((f) => `${f.host} ${f.check_id}`);
  const known = new Set(have);
  const inScope = items.flatMap((i) => {
    const host = normaliseScopeHost(i.host);
    return host && included.has(host) ? [{ ...i, host }] : [];
  });
  const fresh = inScope.filter((i) => !known.has(`${i.host} ${i.checkId}`)).sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]);
  const adding = fresh.slice(0, Math.max(0, MAX_IMPORTED - have.length));
  const counts = { alreadyListed: inScope.length - fresh.length, notInScope: items.length - inScope.length, leftOut: fresh.length - adding.length };
  if (adding.length === 0) return { ok: true, data: { added: 0, ...counts } };
  const { data, error } = await admin
    .from("engagement_findings")
    .upsert(
      adding.map((i) => ({
        engagement_id: engagement.id,
        owner: engagement.owner,
        source: "import",
        host: i.host,
        check_id: i.checkId,
        severity: i.severity,
        cvss_vector: i.cvssVector,
        title: hideSecrets(i.title).slice(0, 300),
        evidence: hideSecrets(i.evidence).slice(0, 4000),
        remediation: hideSecrets(i.remediation).slice(0, 6000),
        cve_ids: cveIdsIn(i.checkId, i.title, i.evidence),
        created_by: actorId,
      })),
      { onConflict: "engagement_id,host,check_id", ignoreDuplicates: true },
    )
    .select("id");
  if (error) return { ok: false, error };
  return { ok: true, data: { added: data?.length ?? 0, ...counts } };
}

/** Adds one log entry per completed scan of an in-scope system in the window. Scans already logged are skipped. */
export async function importScanActivity(admin: SupabaseClient, engagement: EngagementRef, actorId: string): Promise<Loaded<{ added: number; leftOut: number }>> {
  const loaded = await loadEngagementScans(admin, engagement);
  if (!loaded.ok) return { ok: false, error: { message: loaded.error } };
  const listed = await admin.from("engagement_activity").select("scan_id").eq("engagement_id", engagement.id).limit(MAX_ENTRIES);
  if (listed.error) return { ok: false, error: listed.error };
  const have = (listed.data ?? []) as Array<{ scan_id: string | null }>;
  const known = new Set(have.map((a) => a.scan_id));
  const fresh = loaded.scans.filter((s) => !known.has(s.id));
  const scans = fresh.slice(0, Math.max(0, MAX_IMPORTED - have.length));
  const leftOut = fresh.length - scans.length;
  if (scans.length === 0) return { ok: true, data: { added: 0, leftOut } };
  const { data, error } = await admin
    .from("engagement_activity")
    .upsert(
      scans.map((s) => {
        const started = s.startedAt ?? s.createdAt;
        const ended = s.completedAt && Date.parse(s.completedAt) >= Date.parse(started) ? s.completedAt : null;
        return {
          engagement_id: engagement.id,
          owner: engagement.owner,
          host: s.host,
          kind: "automated",
          description: "Automated checks of this system",
          started_at: started,
          ended_at: ended,
          scan_id: s.id,
          created_by: actorId,
        };
      }),
      { onConflict: "engagement_id,scan_id", ignoreDuplicates: true },
    )
    .select("id");
  if (error) return { ok: false, error };
  return { ok: true, data: { added: data?.length ?? 0, leftOut } };
}

export type CustomerFinding = Omit<LiveFinding, "source" | "scan_id" | "check_id"> & { screenshots: Screenshot[]; /** The Threat Watch threats it belongs with. Null when they couldn't be read. */ threats: FindingThreat[] | null };
export type CustomerProgress = { coverage: CoverageEntry[]; findings: CustomerFinding[]; activity: ActivityEntry[]; defence: DefenceSummary };

/** Everything the customer may see about the test so far. A failed read is a failure, never an empty list. */
export async function loadCustomerProgress(admin: SupabaseClient, { id: engagementId, owner }: Pick<EngagementRow, "id" | "owner">): Promise<Loaded<CustomerProgress>> {
  const [coverage, findings, activity, shots] = await Promise.all([loadCoverageWithTests(admin, engagementId), loadLiveFindings(admin, engagementId, "customer"), loadActivity(admin, engagementId, "customer"), loadScreenshots(admin, engagementId)]);
  if (!coverage.ok) return coverage;
  if (!findings.ok) return findings;
  if (!activity.ok) return activity;
  if (!shots.ok) return shots;
  const threats = await loadFindingThreats(admin, owner, findings.data.filter((f) => f.status === "confirmed"));
  if (!threats.ok) console.error("[engagement-progress] the threats behind the findings couldn't be read:", threats.error.message);
  return {
    ok: true,
    data: {
      // The analyst's working note stays ours until the area is ruled out, when it is the reason why.
      coverage: coverage.data.map((c) => (c.status === "not_applicable" ? c : { ...c, note: "" })),
      findings: findings.data.map((f) => customerFinding(f, shots.data.get(f.id) ?? [], threats.ok ? (threats.data.get(f.id) ?? []) : null)),
      activity: activity.data,
      defence: summariseDefence(activity.data),
    },
  };
}

/** A withdrawn finding keeps its title and the reason, not the detail we no longer stand behind. */
function customerFinding(f: LiveFinding, screenshots: Screenshot[], threats: FindingThreat[] | null): CustomerFinding {
  const { source: _source, scan_id: _scan, check_id: _check, ...shown } = f;
  return f.status === "withdrawn" ? { ...shown, evidence: "", business_impact: "", remediation: "", cvss_vector: null, attack_refs: [], cve_ids: [], screenshots: [], threats: [] } : { ...shown, screenshots, threats };
}

/**
 * Puts the analyst's own findings into a report draft. A confirmed finding
 * replaces the scan's copy of the same one and comes first; a withdrawn one stays
 * on the list as a false positive, left out, and so does one ruled out; a draft changes nothing. At most
 * MAX_REPORT_ITEMS; `dropped` counts what didn't fit.
 */
export function mergeLiveFindings(drafted: { items: DraftEngagementItem[]; dropped: number }, live: readonly LiveFinding[]): { items: (DraftEngagementItem & { cvss_vector: string | null })[]; dropped: number } {
  const key = (host: string, checkId: string) => `${host} ${checkId}`;
  const byKey = new Map(live.map((f) => [key(f.host, f.check_id), f]));
  const confirmed = live
    .filter((f) => f.status === "confirmed")
    .map((f) => ({
      host: f.host,
      check_id: f.check_id,
      severity: f.severity,
      title: f.title,
      included: true,
      priority: 1,
      outcome: "confirmed" as const,
      exploitability_band: drafted.items.find((i) => i.host === f.host && i.check_id === f.check_id)?.exploitability_band ?? null,
      evidence: f.evidence,
      business_impact: f.business_impact,
      remediation: f.remediation,
      analyst_note: "",
      attack_refs: f.attack_refs,
      retest_status: "not_retested" as const,
      scan_id: f.scan_id,
      found_at: f.found_at,
      cvss_vector: f.cvss_vector,
    }));
  const rest = drafted.items
    .filter((i) => byKey.get(key(i.host, i.check_id))?.status !== "confirmed")
    .map((i) => {
      const found = byKey.get(key(i.host, i.check_id));
      if (found?.status !== "withdrawn" && found?.status !== "ruled_out") return { ...i, cvss_vector: null };
      const falseAlarm = found.status === "withdrawn" || found.rule_out_reason === "false_alarm";
      return { ...i, cvss_vector: null, included: false, outcome: falseAlarm ? ("false_positive" as const) : ("not_confirmed" as const) };
    });
  const all = [...confirmed, ...rest];
  return { items: all.slice(0, MAX_REPORT_ITEMS).map((i, n) => ({ ...i, priority: n + 1 })), dropped: drafted.dropped + Math.max(0, all.length - MAX_REPORT_ITEMS) };
}
