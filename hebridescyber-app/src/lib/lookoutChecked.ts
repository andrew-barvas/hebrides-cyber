// What a Lookout report couldn't check: sites with no finished scan in the
// period, and checks that didn't finish in each site's latest one
// (checkGaps.ts). Without it, a site nobody looked at reads as a clean one.
import type { SupabaseClient } from "@supabase/supabase-js";
import { checkGaps } from "./checkGaps";
import { escapeHtml } from "./email";
import { hostOf } from "./findingLifecycle";
import { CHECKED_TITLE, CHECKED_UNREADABLE, siteText, uncheckedSites, checkedSummary, type ReportChecked } from "./lookoutCheckedText";
import { readAllRows } from "./pagedRead";

/** How far back to look for a full scan behind quick ones. */
const EARLIER_SCANS = 10;
const hasDeep = (r: Record<string, unknown>) => Boolean(r.extended && typeof r.extended === "object" && Object.keys(r.extended).length > 0);

async function readResults(admin: SupabaseClient, scanId: string): Promise<Record<string, unknown> | null> {
  const { data, error } = await admin.from("scan_results").select("results").eq("scan_id", scanId).maybeSingle();
  return error ? null : ((data as { results: Record<string, unknown> | null } | null)?.results ?? null);
}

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
    const scansOf = (host: string) => scans.rows.filter((s) => hostOf(s.target_url) === host).sort((x, y) => Date.parse(y.created_at) - Date.parse(x.created_at));
    const sites = [];
    // One at a time: a scan's stored results can be large.
    for (const host of hosts) {
      const [newest, ...earlier] = scansOf(host);
      if (!newest) {
        sites.push({ host, scannedOn: null, gaps: [] });
        continue;
      }
      const results = await readResults(admin, newest.id);
      if (!results) return { ok: false };
      const gaps = checkGaps(results);
      // A quick scan runs no deep checks, so those come from the last scan that did.
      if (!hasDeep(results)) {
        for (const scan of earlier.slice(0, EARLIER_SCANS)) {
          const before = await readResults(admin, scan.id);
          if (!before) return { ok: false };
          if (!hasDeep(before)) continue;
          gaps.push(...checkGaps({ extended: before.extended }));
          break;
        }
      }
      sites.push({ host, scannedOn: newest.created_at.slice(0, 10), gaps: gaps.map(({ name, status }) => ({ name, status })) });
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
