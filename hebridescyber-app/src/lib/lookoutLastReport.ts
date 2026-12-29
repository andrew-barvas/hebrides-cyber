// What became of the findings in the customer's previous Lookout report. "Fixed"
// means a later scan that could have seen the finding no longer did
// (findingLifecycle.ts sets resolved_at on that rule). A finding we hold no
// record of, or that nothing has looked for since, is "not checked since". A
// major threat is followed up in Threat Watch's own record instead.
import type { SupabaseClient } from "@supabase/supabase-js";
import { escapeHtml } from "./email";
import { loadFindingHistory, type DriftLifecycleRow } from "./estateDrift";
import { findingCheckIds } from "./findingConsolidation";
import { hostOf } from "./findingLifecycle";
import { triageKey } from "./findingTriage";
import { exposureIdOf, isThreatItem, threatOutcome } from "./lookoutThreatItems";
import { readAllRows } from "./pagedRead";
import { loadFixReport } from "./threatWatch/fixReport";
import { LAST_REPORT_NOTE, LAST_REPORT_TITLE, LAST_REPORT_UNREADABLE, day, outcomeText, type LastReport, type LastReportOutcome } from "./lookoutLastReportText";

type ScanFindings = Array<{ checkId?: string; corroboratedBy?: Array<{ checkId: string }> }>;

/**
 * Findings marked resolved only because the newest scan reports the same issue
 * under another tool's name (planLifecycleSync's `merged`). Null: couldn't tell.
 */
export async function stillReportedAs(admin: SupabaseClient, owner: string, resolved: DriftLifecycleRow[]): Promise<Set<string> | null> {
  if (resolved.length === 0) return new Set();
  const since = resolved.map((f) => f.resolved_at!).sort()[0];
  const scans = await readAllRows<{ id: string; target_url: string; created_at: string }>(() => admin.from("scans").select("id, target_url, created_at").eq("owner", owner).eq("status", "completed").gte("created_at", since));
  if (!scans.ok) return null;
  const hosts = new Set(resolved.map((f) => f.target_host));
  const newest = new Map<string, { id: string; created_at: string }>();
  for (const s of scans.rows) {
    const host = hostOf(s.target_url);
    if (host && hosts.has(host) && !(Date.parse(newest.get(host)?.created_at ?? "") >= Date.parse(s.created_at))) newest.set(host, s);
  }
  const still = new Set<string>();
  // One at a time: a scan's findings can be large.
  for (const [host, scan] of newest) {
    const read = await admin.from("scan_results").select("scan_id, findings:results->findings").eq("scan_id", scan.id).maybeSingle();
    if (read.error) return null;
    for (const f of ((read.data as { findings: ScanFindings | null } | null)?.findings ?? [])) for (const id of findingCheckIds(f)) still.add(triageKey(host, id));
  }
  return still;
}

/** Compares this report with the newest one sent for an earlier period. Never throws: a failed read is `ok: false`. */
export async function loadLastReport(admin: SupabaseClient, report: { id: string; customer: string; period_end: string }, now = new Date()): Promise<LastReport> {
  try {
    const previous = await admin
      .from("lookout_reports")
      .select("id, period_end")
      .eq("customer", report.customer)
      .in("status", ["published", "acknowledged"])
      .neq("id", report.id)
      .lt("period_end", report.period_end)
      .order("period_end", { ascending: false })
      .limit(1)
      .maybeSingle();
    if (previous.error) return { ok: false };
    const last = previous.data as { id: string; period_end: string } | null;
    if (!last) return null;

    const read = await admin.from("lookout_report_items").select("host, check_id, severity, title").eq("report_id", last.id).eq("included", true).order("priority", { ascending: true });
    if (read.error) return { ok: false };
    const items = (read.data ?? []) as Array<{ host: string; check_id: string; severity: string; title: string }>;
    if (items.length === 0) return null;

    const history = await loadFindingHistory(admin, report.customer, new Date(`${last.period_end}T00:00:00Z`), now);
    if (!history.ok || !history.available) return { ok: false };
    const known = new Map(history.lifecycle.map((f) => [triageKey(f.target_host, f.check_id), f]));
    const resolved = items.map((i) => known.get(triageKey(i.host, i.check_id))).filter((f): f is DriftLifecycleRow => Boolean(f?.resolved_at));
    const still = await stillReportedAs(admin, report.customer, resolved);
    if (!still) return { ok: false };
    const reportedUntil = Date.parse(`${last.period_end}T23:59:59Z`);
    const threats = items.some((i) => isThreatItem(i.check_id)) ? await loadFixReport(admin, report.customer, { now }) : null;
    if (threats && !threats.ok) return { ok: false };
    const exposures = new Map((threats?.threats ?? []).flatMap((t) => t.assets.map((a) => [a.exposureId, a] as const)));
    const outcomeOf = (host: string, checkId: string): LastReportOutcome => {
      const key = triageKey(host, checkId);
      const finding = known.get(key);
      const decided = history.triage.get(host, checkId)?.state;
      if (decided === "false_positive") return "not_an_issue";
      if (decided === "not_applicable") return "not_applicable";
      if (!finding) return "not_checked";
      if (finding.resolved_at && !still.has(key)) return "fixed";
      if (!finding.resolved_at && !(Date.parse(finding.last_seen_at ?? "") > reportedUntil)) return "not_checked";
      return decided === "accepted_risk" ? "accepted" : "open";
    };
    return {
      ok: true,
      periodEnd: last.period_end,
      items: items.map(({ host, check_id, severity, title }) => {
        if (isThreatItem(check_id)) return { host, title, severity, ...threatOutcome(exposures.get(exposureIdOf(check_id)), reportedUntil) };
        const outcome = outcomeOf(host, check_id);
        return { host, title, severity, outcome, fixedOn: outcome === "fixed" ? known.get(triageKey(host, check_id))!.resolved_at!.slice(0, 10) : null };
      }),
    };
  } catch {
    return { ok: false };
  }
}

/** The section as HTML for the PDF, in the tags htmlPdf.ts can draw. */
export function lastReportSectionHtml(last: LastReport | undefined): string {
  const e = escapeHtml;
  if (!last) return "";
  if (!last.ok) return `<h2>${e(LAST_REPORT_TITLE)}</h2><p class="muted">${e(LAST_REPORT_UNREADABLE)}</p>`;
  return `<h2>${e(LAST_REPORT_TITLE)}</h2><p class="muted">From your report to ${e(day(last.periodEnd))}. ${e(LAST_REPORT_NOTE)}</p>
    <table><thead><tr><th>Finding</th><th>Where</th><th>Now</th></tr></thead><tbody>${last.items
      .map((i) => `<tr><td>${e(i.title)}</td><td>${e(i.host)}</td><td>${e(outcomeText(i))}</td></tr>`)
      .join("")}</tbody></table>`;
}
