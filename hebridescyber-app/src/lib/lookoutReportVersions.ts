// A published Lookout report stays as it was sent (migration 125). Publishing
// keeps everything the customer's page and PDF show, and both read that copy
// back, so later scans, a later fix or a changed plan can't alter a report
// somebody has already been given. A draft is built from today's data, and so is
// a report published before copies were kept. The screenshots aren't in the copy:
// they are still looked up from the scans up to the period's end.
import type { SupabaseClient } from "@supabase/supabase-js";
import type { Loaded } from "./engagementProgress";
import { loadReportChecked } from "./lookoutChecked";
import type { ReportChecked } from "./lookoutCheckedText";
import { loadLastReport } from "./lookoutLastReport";
import type { LastReport } from "./lookoutLastReportText";
import { loadReportBreaches, type ReportBreaches } from "./lookoutBreaches";
import { loadReportLookalikes, type ReportLookalikes } from "./lookoutLookalikes";
import type { ReportStatus } from "./lookoutReports";
import { loadAwarenessEvidence, type AwarenessEvidence } from "./phishing/awarenessEvidence";
import { loadReportTrends, type ReportTrends } from "./reportTrends";
import { addReportVersion, openVersion } from "./reportVersions";
import type { FixReport } from "./threatWatch/fixEvidence";
import { loadFixReport } from "./threatWatch/fixReport";

export const LOOKOUT_VERSIONS = "lookout_report_versions";

export type LookoutReportItem = { id: string; host: string; check_id: string; severity: string; title: string; priority: number; analyst_note: string; business_impact: string; fix_owner: string };
export type LookoutReportContent = {
  period_start: string;
  period_end: string;
  summary: string;
  items: LookoutReportItem[];
  /** The scan whose host screenshots show as the gallery on the page. */
  galleryScanId: string | null;
  lookalikes: ReportLookalikes;
  breaches: ReportBreaches;
  trends: ReportTrends;
  awareness: AwarenessEvidence | null;
  threats: FixReport;
  lastReport: LastReport;
  /** Missing from copies kept before it was recorded. */
  checked?: ReportChecked;
};
export type LookoutReportRow = { id: string; customer: string; period_start: string; period_end: string; status: ReportStatus; summary: string; published_at: string | null; acknowledged_at: string | null };
/** `keptVersion` is null when `content` was built from today's data. */
export type LoadedLookoutReport = { report: LookoutReportRow; content: LookoutReportContent; keptVersion: number | null };

const REPORT_COLUMNS = "id, customer, period_start, period_end, status, summary, published_at, acknowledged_at";
const ITEM_COLUMNS = "id, host, check_id, severity, title, priority, analyst_note, business_impact, fix_owner";

async function readRow(admin: SupabaseClient, id: string): Promise<Loaded<LookoutReportRow | null>> {
  const { data, error } = await admin.from("lookout_reports").select(REPORT_COLUMNS).eq("id", id).maybeSingle();
  return error ? { ok: false, error } : { ok: true, data: data as LookoutReportRow | null };
}

/** The report from today's data, and the names of any sections that couldn't be read. */
async function buildContent(admin: SupabaseClient, row: LookoutReportRow): Promise<Loaded<{ content: LookoutReportContent; unread: string[] }>> {
  const { customer, period_start, period_end } = row;
  const until = `${period_end}T23:59:59Z`;
  let awarenessRead = true;
  const [items, scan, lookalikes, breaches, trends, awareness, threats, lastReport, checked] = await Promise.all([
    admin.from("lookout_report_items").select(ITEM_COLUMNS).eq("report_id", row.id).eq("included", true).order("priority", { ascending: true }),
    admin.from("scans").select("id").eq("owner", customer).eq("status", "completed").lte("created_at", until).order("created_at", { ascending: false }).limit(1).maybeSingle(),
    loadReportLookalikes(admin, customer, period_start, period_end),
    loadReportBreaches(admin, customer, period_end),
    loadReportTrends(admin, customer, period_start, period_end),
    loadAwarenessEvidence(admin, customer, new Date(until)).catch(() => {
      awarenessRead = false;
      return null;
    }),
    loadFixReport(admin, customer, { period: { start: period_start, end: period_end } }),
    loadLastReport(admin, row),
    loadReportChecked(admin, customer, period_start, period_end),
  ]);
  if (items.error) return { ok: false, error: items.error };
  if (scan.error) return { ok: false, error: scan.error };
  const unread = [
    lookalikes.failed && "lookalike domains",
    breaches.failed && "data breaches",
    trends.failed && "score history",
    !awarenessRead && "staff training",
    threats && !threats.ok && "Threat Watch",
    lastReport && !lastReport.ok && "the previous report's findings",
    !checked.ok && "what was checked",
  ].filter((s): s is string => Boolean(s));
  return {
    ok: true,
    data: {
      unread,
      content: { period_start, period_end, summary: row.summary, items: (items.data ?? []) as LookoutReportItem[], galleryScanId: (scan.data as { id: string } | null)?.id ?? null, lookalikes, breaches, trends, awareness, threats, lastReport, checked },
    },
  };
}

/** What a reader of this report should see now. Null data: there is no such report. Who may read it is the caller's job. */
export async function loadLookoutReport(admin: SupabaseClient, id: string): Promise<Loaded<LoadedLookoutReport | null>> {
  const row = await readRow(admin, id);
  if (!row.ok) return row;
  const report = row.data;
  if (!report) return { ok: true, data: null };
  if (report.status !== "draft") {
    const kept = await openVersion(admin, LOOKOUT_VERSIONS, id);
    if (!kept.ok) return kept;
    if (kept.data) return { ok: true, data: { report, content: JSON.parse(kept.data.content) as LookoutReportContent, keptVersion: kept.data.version } };
  }
  const built = await buildContent(admin, report);
  return built.ok ? { ok: true, data: { report, content: built.data.content, keptVersion: null } } : built;
}

/** Keeps the report as it stands. Refuses when a section couldn't be read: the copy is what the customer sees from now on. */
export async function keepLookoutVersion(admin: SupabaseClient, id: string, actorId: string, opts: { now?: Date; onlyIfChanged?: boolean } = {}): Promise<Loaded<{ version: number; sha256: string }>> {
  try {
    const row = await readRow(admin, id);
    if (!row.ok) return row;
    if (!row.data) return { ok: false, error: { message: "the report could not be read back" } };
    const built = await buildContent(admin, row.data);
    if (!built.ok) return built;
    if (built.data.unread.length > 0) return { ok: false, error: { message: `these sections couldn't be read: ${built.data.unread.join(", ")}` } };
    return await addReportVersion(admin, LOOKOUT_VERSIONS, { reportId: id, content: JSON.stringify(built.data.content, null, 2), columns: { customer: row.data.customer }, actorId, now: opts.now ?? new Date(), onlyIfChanged: opts.onlyIfChanged });
  } catch (err) {
    return { ok: false, error: { message: (err as Error).message } };
  }
}
