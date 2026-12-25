// What a Lookout report couldn't check: sites with no finished scan in the
// period, and checks that didn't finish in each site's latest one
// (checkGaps.ts). Without it, a site nobody looked at reads as a clean one.
import type { SupabaseClient } from "@supabase/supabase-js";
import { checkGaps } from "./checkGaps";
import { escapeHtml } from "./email";
import { hostOf } from "./findingLifecycle";
import { CHECKED_TITLE, CHECKED_UNREADABLE, siteText, uncheckedSites, checkedSummary, type ReportChecked } from "./lookoutCheckedText";
import { readAllRows } from "./pagedRead";

/** Never throws: a failed read is `ok: false`. */
export async function loadReportChecked(admin: SupabaseClient, customer: string, periodStart: string, periodEnd: string): Promise<ReportChecked> {
  try {
    const [targets, scans] = await Promise.all([
      readAllRows<{ id: string; target_url: string }>(() => admin.from("monitored_targets").select("id, target_url").eq("owner", customer)),
      readAllRows<{ id: string; target_url: string; created_at: string }>(() =>
        admin.from("scans").select("id, target_url, created_at").eq("owner", customer).eq("status", "completed").gte("created_at", `${periodStart}T00:00:00Z`).lte("created_at", `${periodEnd}T23:59:59Z`),
      ),
    ]);
    if (!targets.ok || !scans.ok) return { ok: false };
    const hosts = [...new Set(targets.rows.map((t) => hostOf(t.target_url)).filter((h): h is string => h !== null))].sort();
    const newest = new Map<string, { id: string; created_at: string }>();
    for (const s of scans.rows) {
      const host = hostOf(s.target_url);
      const seen = host ? newest.get(host) : undefined;
      if (host && (!seen || Date.parse(s.created_at) > Date.parse(seen.created_at))) newest.set(host, s);
    }
    const sites = [];
    // One at a time: a scan's stored results can be large.
    for (const host of hosts) {
      const scan = newest.get(host);
      if (!scan) {
        sites.push({ host, scannedOn: null, gaps: [] });
        continue;
      }
      const read = await admin.from("scan_results").select("results").eq("scan_id", scan.id).maybeSingle();
      const results = (read.data as { results: Record<string, unknown> | null } | null)?.results;
      if (read.error || !results) return { ok: false };
      sites.push({ host, scannedOn: scan.created_at.slice(0, 10), gaps: checkGaps(results).map(({ name, status }) => ({ name, status })) });
    }
    return { ok: true, sites };
  } catch {
    return { ok: false };
  }
}

/** The section as HTML for the PDF, in the tags htmlPdf.ts can draw. */
export function checkedSectionHtml(checked: ReportChecked | undefined): string {
  const e = escapeHtml;
  if (!checked) return "";
  if (!checked.ok) return `<h2>${e(CHECKED_TITLE)}</h2><p class="muted">${e(CHECKED_UNREADABLE)}</p>`;
  const rows = uncheckedSites(checked);
  return `<h2>${e(CHECKED_TITLE)}</h2><p>${e(checkedSummary(checked))}</p>${
    rows.length ? `<table><thead><tr><th>Site</th><th>Not checked</th></tr></thead><tbody>${rows.map((s) => `<tr><td>${e(s.host)}</td><td>${e(siteText(s))}</td></tr>`).join("")}</tbody></table>` : ""
  }`;
}
