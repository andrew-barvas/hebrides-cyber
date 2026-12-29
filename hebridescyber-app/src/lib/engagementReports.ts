// The engagement report (migration 106, docs/superpowers/specs/
// 2026-12-18-engagement-report-design.md): what the customer gets at the end
// of an Exploit engagement. An analyst drafts it from the engagement's
// findings, sets each one's outcome, evidence, impact, fix and retest status,
// and publishes it; the customer reads it and confirms they've read it.
//
// Nothing links a finding to an engagement, so "this engagement's findings"
// are the findings of completed scans of its included, still-in-scope hosts
// inside its window (the owner's own routine scans of those hosts too: the
// analyst sees each item's source scan time and drops what the engagement
// didn't test). Everything above the loader is pure.
//
// Delivery only: nothing here sends traffic or starts a scan, and the draft
// copies only what the customer's own scan report already shows them.
import type { SupabaseClient } from "@supabase/supabase-js";
import type { EngagementRow } from "./engagements";
import type { EngagementOutcome } from "./engagementReportRules";
import { hostOf } from "./findingLifecycle";
import { SEVERITIES, type FindingSeverity } from "./findingsView";
import { getAttackRefs } from "./scanners/attackMap";
import { hideSecrets } from "./secretText";

export { ENGAGEMENT_OUTCOMES, RETEST_STATUSES, canDraftReport, publishProblem, type EngagementOutcome, type RetestStatus } from "./engagementReportRules";

/** Most items one report holds; the admin PATCH accepts the same number. */
export const MAX_REPORT_ITEMS = 200;
export const EVIDENCE_DRAFT_CHARS = 2000;
const REMEDIATION_MAX = 6000;
/** Rows per scans page (PostgREST's default cap), and the most pages read: 20,000 scans in one window. */
const SCANS_PAGE = 1000;
const SCANS_PAGES_MAX = 20;
const IDS_PER_QUERY = 100;

export const NO_WINDOW_ERROR = "This engagement has no testing window set.";

export type ReportScan = {
  id: string;
  host: string;
  createdAt: string;
  findings: Array<{ checkId?: string; severity?: string; title?: string; detail?: string; remediation?: string; exploitabilityAssessment?: { band?: string } }>;
};

export type CollectedFinding = {
  host: string;
  checkId: string;
  severity: FindingSeverity;
  title: string;
  detail: string;
  remediation: string;
  scanId: string;
  foundAt: string;
  band: string | null;
  /** When the host's last scan in the window ran. */
  hostLastScanAt: string;
  /** Did that last scan still report this finding? */
  inHostLastScan: boolean;
};

export type DraftEngagementItem = {
  host: string;
  check_id: string;
  severity: FindingSeverity;
  title: string;
  included: boolean;
  priority: number;
  outcome: EngagementOutcome;
  exploitability_band: string | null;
  evidence: string;
  business_impact: string;
  remediation: string;
  analyst_note: string;
  attack_refs: Array<{ id: string; name: string }>;
  retest_status: "not_retested";
  scan_id: string | null;
  found_at: string;
};

const SEVERITY_SET: ReadonlySet<string> = new Set(SEVERITIES);
const SEVERITY_RANK: Record<string, number> = Object.fromEntries(SEVERITIES.map((s, i) => [s, i]));
const BAND_RANK: Record<string, number> = { reproduced: 0, likely: 1, plausible: 2, theoretical: 3, not_exploitable_as_observed: 4 };
const NO_BAND_RANK = 5;

/** Pure: one entry per (host, checkId), from the latest scan in `scans` that reported it. */
export function collectEngagementFindings(scans: ReportScan[], includedHosts: ReadonlySet<string>): CollectedFinding[] {
  const inScope = scans.filter((s) => includedHosts.has(s.host)).sort((a, b) => Date.parse(a.createdAt) - Date.parse(b.createdAt));
  const byKey = new Map<string, CollectedFinding>();
  const lastScan = new Map<string, { at: string; keys: Set<string> }>();
  for (const s of inScope) {
    const keys = new Set<string>();
    for (const f of s.findings) {
      if (!f.checkId) continue;
      const key = `${s.host} ${f.checkId}`;
      keys.add(key);
      byKey.set(key, {
        host: s.host,
        checkId: f.checkId,
        severity: SEVERITY_SET.has(f.severity ?? "") ? (f.severity as FindingSeverity) : "info",
        title: f.title?.trim() || f.checkId,
        detail: f.detail ?? "",
        remediation: f.remediation ?? "",
        scanId: s.id,
        foundAt: s.createdAt,
        band: f.exploitabilityAssessment?.band ?? null,
        hostLastScanAt: s.createdAt,
        inHostLastScan: true,
      });
    }
    lastScan.set(s.host, { at: s.createdAt, keys });
  }
  return [...byKey.entries()].map(([key, f]) => {
    const last = lastScan.get(f.host)!;
    return { ...f, hostLastScanAt: last.at, inHostLastScan: last.keys.has(key) };
  });
}

/** Pure: most usable first (exploitability band), then severity, then host and check. */
export function rankCollected(findings: CollectedFinding[]): CollectedFinding[] {
  const band = (f: CollectedFinding) => (f.band !== null && f.band in BAND_RANK ? BAND_RANK[f.band] : NO_BAND_RANK);
  return [...findings].sort(
    (a, b) => band(a) - band(b) || SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || a.host.localeCompare(b.host) || a.checkId.localeCompare(b.checkId),
  );
}

function draftOutcome(band: string | null): EngagementOutcome {
  if (band === "reproduced") return "confirmed";
  if (band === "not_exploitable_as_observed") return "not_confirmed";
  return "not_tested";
}

/** Pure: the draft's items, in the order given, at most MAX_REPORT_ITEMS. */
export function draftReportItems(ranked: CollectedFinding[]): { items: DraftEngagementItem[]; dropped: number } {
  const items = ranked.slice(0, MAX_REPORT_ITEMS).map(
    (f, i): DraftEngagementItem => ({
      host: f.host,
      check_id: f.checkId,
      severity: f.severity,
      title: hideSecrets(f.title),
      included: f.severity !== "info",
      priority: i + 1,
      outcome: draftOutcome(f.band),
      exploitability_band: f.band,
      evidence: hideSecrets(f.detail).slice(0, EVIDENCE_DRAFT_CHARS),
      business_impact: "",
      remediation: hideSecrets(f.remediation).slice(0, REMEDIATION_MAX),
      analyst_note: f.inHostLastScan ? "" : `Not seen in the last scan of this host on ${f.hostLastScanAt.slice(0, 10)}.`,
      attack_refs: getAttackRefs(f.checkId).map(({ id, name }) => ({ id, name })),
      retest_status: "not_retested",
      scan_id: f.scanId,
      found_at: f.foundAt,
    }),
  );
  return { items, dropped: Math.max(0, ranked.length - MAX_REPORT_ITEMS) };
}

function joinList(parts: string[]): string {
  return parts.length <= 1 ? (parts[0] ?? "") : `${parts.slice(0, -1).join(", ")} and ${parts[parts.length - 1]}`;
}

/** Pure: one factual starting sentence for the executive summary, for the analyst to rewrite. */
export function draftReportSummary(items: DraftEngagementItem[], hostCount: number): string {
  const systems = `${hostCount} system${hostCount === 1 ? "" : "s"}`;
  const included = items.filter((i) => i.included);
  if (included.length === 0) return `No findings were recorded on the ${systems} in scope during the testing window.`;
  const counts = SEVERITIES.map((s) => [s, included.filter((i) => i.severity === s).length] as const).filter(([, n]) => n > 0);
  return `Testing of the ${systems} in scope found ${included.length} issue${included.length === 1 ? "" : "s"}: ${joinList(counts.map(([s, n]) => `${n} ${s}`))}.`;
}

type LoadResult = { ok: true; findings: CollectedFinding[]; includedHosts: string[] } | { ok: false; error: string };

export type EngagementScan = { id: string; host: string; createdAt: string; startedAt: string | null; completedAt: string | null };
type ScopeRow = { host: string; included: boolean; taken_out_at?: string | null; joined_at?: string | null; removed_at?: string | null };
type ScansResult = { ok: true; scans: EngagementScan[]; includedHosts: string[] } | { ok: false; error: string };

/** Completed scans of the engagement's in-scope hosts inside its window, oldest first. `includedHosts` has any taken out part-way too. */
export async function loadEngagementScans(admin: SupabaseClient, e: Pick<EngagementRow, "id" | "owner" | "window_start" | "window_end">): Promise<ScansResult> {
  if (!e.window_start || !e.window_end) return { ok: false, error: NO_WINDOW_ERROR };

  const { data: scope, error: scopeError } = await admin.from("engagement_scope_hosts").select("host, included, taken_out_at, joined_at").eq("engagement_id", e.id).is("removed_at", null);
  if (scopeError) return { ok: false, error: scopeError.message };
  const rows = ((scope ?? []) as ScopeRow[]).filter((r) => r.included || r.taken_out_at);
  const includedHosts = [...new Set(rows.map((r) => r.host.toLowerCase()))].sort();
  // One taken out part-way was in scope until then, so only its earlier scans count.
  const until = new Map(rows.flatMap((r) => (r.taken_out_at ? [[r.host.toLowerCase(), Date.parse(r.taken_out_at)] as const] : [])));
  // One that joined part-way, or was put back, counts only for the times it was in.
  const joined = new Set(((scope ?? []) as ScopeRow[]).filter((r) => r.joined_at).map((r) => r.host.toLowerCase()));
  const periods = new Map<string, Array<[number, number]>>();
  if (joined.size > 0) {
    const { data: history, error: historyError } = await admin.from("engagement_scope_hosts").select("host, included, joined_at, removed_at").eq("engagement_id", e.id).in("host", [...joined]);
    if (historyError) return { ok: false, error: historyError.message };
    for (const r of (history ?? []) as ScopeRow[]) {
      const host = r.host.toLowerCase();
      if (r.included && joined.has(host)) periods.set(host, [...(periods.get(host) ?? []), [r.joined_at ? Date.parse(r.joined_at) : -Infinity, r.removed_at ? Date.parse(r.removed_at) : Infinity]]);
    }
  }
  const wasIn = (host: string, at: number) => periods.get(host)?.some(([from, to]) => at >= from && at < to) ?? at < (until.get(host) ?? Infinity);
  if (includedHosts.length === 0) return { ok: true, scans: [], includedHosts };
  const included = new Set(includedHosts);

  // Every scan of the owner's in the window, page by page: an account with many
  // monitored sites can run well over one page of scans in a fortnight, and the
  // latest ones decide each finding's copy and whether it was still seen.
  const scanRows: Array<{ id: string; target_url: string; created_at: string; started_at?: string | null; completed_at?: string | null }> = [];
  for (let page = 0; page < SCANS_PAGES_MAX; page++) {
    const { data, error: scansError } = await admin
      .from("scans")
      .select("id, target_url, created_at, started_at, completed_at")
      .eq("owner", e.owner)
      .eq("status", "completed")
      .gte("created_at", e.window_start)
      .lte("created_at", e.window_end)
      .order("created_at", { ascending: true })
      .order("id", { ascending: true })
      .range(page * SCANS_PAGE, (page + 1) * SCANS_PAGE - 1);
    if (scansError) return { ok: false, error: scansError.message };
    const rows = (data ?? []) as typeof scanRows;
    scanRows.push(...rows);
    if (rows.length < SCANS_PAGE) break;
  }
  const scans = scanRows.flatMap((s) => {
    const host = hostOf(s.target_url);
    return host && included.has(host) && wasIn(host, Date.parse(s.created_at)) ? [{ id: s.id, host, createdAt: s.created_at, startedAt: s.started_at ?? null, completedAt: s.completed_at ?? null }] : [];
  });
  return { ok: true, scans, includedHosts };
}

/** The engagement's findings, ranked, from completed scans of its in-scope hosts inside its window. */
export async function loadEngagementFindings(admin: SupabaseClient, e: Pick<EngagementRow, "id" | "owner" | "window_start" | "window_end">): Promise<LoadResult> {
  const loaded = await loadEngagementScans(admin, e);
  if (!loaded.ok) return loaded;
  const { scans, includedHosts } = loaded;
  if (scans.length === 0) return { ok: true, findings: [], includedHosts };

  const findingsByScan = new Map<string, ReportScan["findings"]>();
  for (let i = 0; i < scans.length; i += IDS_PER_QUERY) {
    const ids = scans.slice(i, i + IDS_PER_QUERY).map((s) => s.id);
    const { data, error } = await admin.from("scan_results").select("scan_id, findings:results->findings").in("scan_id", ids);
    if (error) return { ok: false, error: error.message };
    for (const r of (data ?? []) as Array<{ scan_id: string; findings: unknown }>) {
      findingsByScan.set(r.scan_id, Array.isArray(r.findings) ? (r.findings as ReportScan["findings"]) : []);
    }
  }
  const reportScans = scans.map((s) => ({ ...s, findings: findingsByScan.get(s.id) ?? [] }));
  return { ok: true, findings: rankCollected(collectEngagementFindings(reportScans, new Set(includedHosts))), includedHosts };
}
