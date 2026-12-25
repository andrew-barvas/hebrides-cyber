// What became of the findings in the customer's previous Lookout report. "Fixed"
// means a later scan that could have seen the finding no longer did
// (findingLifecycle.ts sets resolved_at on that rule). A finding we hold no
// record of is "not checked since", never fixed.
import type { SupabaseClient } from "@supabase/supabase-js";
import { escapeHtml } from "./email";
import { loadFindingHistory } from "./estateDrift";
import { triageKey } from "./findingTriage";
import { LAST_REPORT_NOTE, LAST_REPORT_TITLE, LAST_REPORT_UNREADABLE, day, outcomeText, type LastReport, type LastReportOutcome } from "./lookoutLastReportText";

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
    return {
      ok: true,
      periodEnd: last.period_end,
      items: items.map(({ host, check_id, severity, title }) => {
        const finding = known.get(triageKey(host, check_id));
        const decided = history.triage.get(host, check_id)?.state;
        const outcome: LastReportOutcome =
          decided === "false_positive" ? "not_an_issue" : !finding ? "not_checked" : finding.resolved_at ? "fixed" : decided ? "accepted" : "open";
        return { host, title, severity, outcome, fixedOn: outcome === "fixed" ? finding!.resolved_at!.slice(0, 10) : null };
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
