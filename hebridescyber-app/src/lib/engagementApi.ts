// What /api/v1/engagements answers with (docs/EXPLOIT-API.md): the same as the
// customer's engagement page, field by field, and no more.
//
// - Findings are the ones on the work list (loadTestFindings): confirmed ones,
//   from the report once it is published. Never a draft or a withdrawn one.
// - A finding carries no evidence. The published report does.
// - The engagement's own id is the only id given.
// - Only the owner's own account is read. There is no way in for an admin, and
//   an id that isn't theirs is null, like one that doesn't exist.
// - A failed read is a failure, never an empty list.
import type { SupabaseClient } from "@supabase/supabase-js";
import { scoreCvss } from "./cvss";
import { areaName, listOf } from "./engagementCoverage";
import { loadFixDates } from "./engagementFixDates";
import { loadCoverage, type Loaded } from "./engagementProgress";
import { engagementReportJson } from "./engagementReportJson";
import { loadEngagementReportForPdf } from "./engagementReportPdf";
import type { RetestStatus } from "./engagementReportRules";
import { loadRetests } from "./engagementRetests";
import type { EngagementRow } from "./engagements";
import { pausesOn } from "./engagementPauseRules";
import { loadScopeChanges, type ScopeChange } from "./engagementScopeChanges";
import type { FindingSeverity } from "./findingsView";
import { readAllRows } from "./pagedRead";
import { isConfirmedFixed, loadTestFindings, type TestFinding } from "./workList";

const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const satisfies readonly FindingSeverity[];

type Row = Pick<EngagementRow, "id" | "reference" | "state" | "window_start" | "window_end" | "created_at" | "closed_at" | "aborted_at" | "customer_paused_at" | "team_paused_at">;
const COLUMNS = "id, reference, state, window_start, window_end, created_at, closed_at, aborted_at, customer_paused_at, team_paused_at";
type Published = { id: string; engagement_id: string; status: string; published_at: string | null };

export type ApiEngagementSummary = Omit<Row, "customer_paused_at" | "team_paused_at"> & { paused: boolean; report_published_at: string | null; findings: { total: number; open: number } & Record<FindingSeverity, number> };
export type ApiEngagement = ApiEngagementSummary & {
  scope: { in_scope: string[]; out_of_scope: string[]; taken_out: Array<{ host: string; at: string }>; changes: ScopeChange[] };
  coverage: Array<{ list: string | null; area: string; name: string; status: string; reason: string | null }>;
  retests: Array<{ status: string; requested_at: string; tested_at: string | null; findings: number; fixed: number }>;
};
export type ApiEngagementFinding = {
  host: string;
  title: string;
  severity: FindingSeverity;
  cvss: { version: "3.1" | "4.0"; score: number; vector: string } | null;
  area: { id: string; name: string } | null;
  cves: string[];
  /** fixed only when a retest showed it and no scan has seen it since. */
  status: "open" | "fixed";
  /** The date both sides agreed, never one only offered. */
  fix_by: string | null;
  found_at: string;
  remediation: string;
  retest: { status: RetestStatus; tested_at: string | null };
};

function summarise(e: Row, report: Published | undefined, all: readonly TestFinding[]): ApiEngagementSummary {
  const own = all.filter((f) => f.engagementId === e.id);
  const count = (severity: FindingSeverity) => own.filter((f) => f.severity === severity).length;
  return {
    id: e.id,
    reference: e.reference,
    state: e.state,
    window_start: e.window_start,
    window_end: e.window_end,
    created_at: e.created_at,
    closed_at: e.closed_at,
    aborted_at: e.aborted_at,
    paused: pausesOn(e).length > 0,
    report_published_at: report?.published_at ?? null,
    findings: { total: own.length, open: own.filter((f) => !isConfirmedFixed(f)).length, critical: count("critical"), high: count("high"), medium: count("medium"), low: count("low"), info: count("info") },
  };
}

/** The account's engagements, newest first. */
export async function loadApiEngagements(admin: SupabaseClient, owner: string): Promise<Loaded<ApiEngagementSummary[]>> {
  const [rows, reports] = await Promise.all([
    readAllRows<Row>(() => admin.from("engagements").select(COLUMNS).eq("owner", owner)),
    readAllRows<Published>(() => admin.from("engagement_reports").select("id, engagement_id, status, published_at").eq("owner", owner)),
  ]);
  if (!rows.ok) return rows;
  if (!reports.ok) return reports;
  let findings: TestFinding[];
  try {
    findings = await loadTestFindings(admin, owner);
  } catch (err) {
    return { ok: false, error: { message: (err as Error).message } };
  }
  const published = new Map(reports.rows.filter((r) => r.status !== "draft").map((r) => [r.engagement_id, r]));
  const newestFirst = [...rows.rows].sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at) || a.id.localeCompare(b.id));
  return { ok: true, data: newestFirst.map((e) => summarise(e, published.get(e.id), findings)) };
}

/** One engagement, or null when this account has none with that id. */
export async function loadApiEngagement(admin: SupabaseClient, owner: string, id: string): Promise<Loaded<ApiEngagement | null>> {
  const list = await loadApiEngagements(admin, owner);
  if (!list.ok) return list;
  const summary = list.data.find((e) => e.id === id);
  if (!summary) return { ok: true, data: null };

  const [scope, changes, coverage, retests] = await Promise.all([
    readAllRows<{ id: string; host: string; included: boolean; taken_out_at?: string | null }>(() => admin.from("engagement_scope_hosts").select("id, host, included, taken_out_at").eq("engagement_id", id).is("removed_at", null)),
    loadScopeChanges(admin, id),
    loadCoverage(admin, id),
    // The page shows retests with the report, so not before it is published.
    summary.report_published_at === null ? ({ ok: true, data: [] } as const) : loadRetests(admin, id),
  ]);
  if (!scope.ok) return scope;
  if (!changes.ok) return changes;
  if (!coverage.ok) return coverage;
  if (!retests.ok) return retests;
  const hosts = (included: boolean) => scope.rows.filter((h) => h.included === included && !h.taken_out_at).map((h) => h.host).sort();
  return {
    ok: true,
    data: {
      ...summary,
      scope: { in_scope: hosts(true), out_of_scope: hosts(false), taken_out: scope.rows.flatMap((h) => (h.taken_out_at ? [{ host: h.host, at: h.taken_out_at }] : [])).sort((a, b) => a.host.localeCompare(b.host)), changes: changes.data },
      // The analyst's note is ours, except as the reason an area doesn't apply (loadCustomerProgress).
      coverage: coverage.data.map((c) => ({ list: listOf(c.area), area: c.area, name: c.name, status: c.status, reason: c.status === "not_applicable" ? c.note : null })),
      retests: retests.data.map((r) => ({ status: r.status, requested_at: r.requested_at, tested_at: r.tested_at, findings: r.items.length, fixed: r.items.filter((i) => i.result === "fixed").length })),
    },
  };
}

type Detail = { id: string; host: string; check_id: string; cvss_vector: string | null; found_at: string; remediation: string };
const DETAIL = "id, host, check_id, cvss_vector, found_at, remediation";

/** The engagement's confirmed findings, worst first, or null when this account has no such engagement. */
export async function loadApiFindings(admin: SupabaseClient, owner: string, id: string): Promise<Loaded<ApiEngagementFinding[] | null>> {
  const engagement = await admin.from("engagements").select("id").eq("id", id).eq("owner", owner).maybeSingle();
  if (engagement.error) return { ok: false, error: engagement.error };
  if (!engagement.data) return { ok: true, data: null };

  const report = await admin.from("engagement_reports").select("id, status").eq("engagement_id", id).maybeSingle();
  if (report.error) return { ok: false, error: report.error };
  const published = report.data && (report.data as { status: string }).status !== "draft" ? (report.data as { id: string }).id : null;

  const [listed, live, reported] = await Promise.all([
    loadFixDates(admin, { id, owner }),
    readAllRows<Detail & { area: string | null; cve_ids: string[] | null }>(() => admin.from("engagement_findings").select(`${DETAIL}, area, cve_ids`).eq("engagement_id", id).eq("status", "confirmed")),
    published
      ? readAllRows<Detail & { retest_status: RetestStatus; retested_at: string | null }>(() => admin.from("engagement_report_items").select(`${DETAIL}, retest_status, retested_at`).eq("report_id", published).eq("included", true).eq("outcome", "confirmed"))
      : null,
  ]);
  if (!listed.ok) return listed;
  if (!live.ok) return live;
  if (reported && !reported.ok) return reported;

  const liveOf = new Map(live.rows.map((f) => [`${f.host} ${f.check_id}`, f]));
  const details = new Map<string, Detail & { retest_status?: RetestStatus; retested_at?: string | null }>((reported ? reported.rows : live.rows).map((f) => [f.id, f]));
  const out: ApiEngagementFinding[] = [];
  for (const f of listed.data) {
    const d = details.get(f.id);
    // Published, or taken back, between the two reads. Half an answer would look whole.
    if (!d) return { ok: false, error: { message: "the engagement's findings changed while they were being read" } };
    const cvss = d.cvss_vector ? scoreCvss(d.cvss_vector) : null;
    const own = liveOf.get(`${d.host} ${d.check_id}`);
    const area = own?.area ?? null;
    const name = areaName(area);
    out.push({
      host: f.host,
      title: f.title,
      severity: f.severity,
      cvss: cvss ? { version: cvss.version, score: cvss.score, vector: cvss.vector } : null,
      area: area && name ? { id: area, name } : null,
      cves: own?.cve_ids ?? [],
      status: f.fixed ? "fixed" : "open",
      fix_by: f.agreed?.dueOn ?? null,
      found_at: d.found_at,
      remediation: d.remediation,
      retest: { status: d.retest_status ?? "not_retested", tested_at: d.retested_at ?? null },
    });
  }
  return { ok: true, data: out.sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || a.host.localeCompare(b.host) || a.title.localeCompare(b.title)) };
}

/** The published report, as the customer's own JSON file. Null when this account has no such engagement or its report isn't published. */
export async function loadApiReport(admin: SupabaseClient, owner: string, id: string): Promise<Loaded<ReturnType<typeof engagementReportJson> | null>> {
  const engagement = await admin.from("engagements").select("id").eq("id", id).eq("owner", owner).maybeSingle();
  if (engagement.error) return { ok: false, error: engagement.error };
  if (!engagement.data) return { ok: true, data: null };
  const report = await admin.from("engagement_reports").select("id").eq("engagement_id", id).maybeSingle();
  if (report.error) return { ok: false, error: report.error };
  if (!report.data) return { ok: true, data: null };
  try {
    const loaded = await loadEngagementReportForPdf(admin, (report.data as { id: string }).id);
    // The status read with the content decides, so a report just taken back to draft isn't given.
    if (!loaded || loaded.owner !== owner || loaded.report.status === "draft") return { ok: true, data: null };
    return { ok: true, data: engagementReportJson(loaded) };
  } catch (err) {
    return { ok: false, error: { message: (err as Error).message } };
  }
}
