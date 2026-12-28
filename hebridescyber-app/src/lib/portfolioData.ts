// Gathers what renderPortfolioReportHtml needs for one account: its monitored
// sites, each site's latest completed scan (matched by hostname, the same
// convention as FleetOverview and findingLifecycle), the account's triage and
// its white-label branding. Server-only (service-role client).
import type { SupabaseClient } from "@supabase/supabase-js";
import type { Finding } from "./scanners";
import type { ReportBranding } from "./executiveReport";
import { hostOf } from "./findingLifecycle";
import { readAllRows } from "./pagedRead";
import { buildTriageIndex, loadTriageForOwner } from "./findingTriage";
import { TREND_DAYS, type PortfolioInput, type PortfolioSiteInput } from "./portfolioReport";
import { loadScoreHistory } from "./reportTrends";

/** Recent completed scans looked at to find each site's latest. */
const SCAN_LOOKBACK = 500;

export async function loadPortfolioInput(db: SupabaseClient, ownerId: string, now: Date = new Date(), { strict = false }: { /** Fail when triage or branding can't be read, for a report nobody looks at before it goes. */ strict?: boolean } = {}): Promise<PortfolioInput> {
  const [targets, scans, sub, triage] = await Promise.all([
    readAllRows<{ id: string; target_url: string }>(() => db.from("monitored_targets").select("id, target_url").eq("owner", ownerId)),
    db.from("scans").select("id, target_url, created_at").eq("owner", ownerId).eq("status", "completed").order("created_at", { ascending: false }).limit(SCAN_LOOKBACK),
    db.from("subscriptions").select("brand_logo_url, brand_name").eq("owner", ownerId).maybeSingle(),
    loadTriageForOwner(db, ownerId),
  ]);
  if (!targets.ok) throw new Error(`Could not read monitored sites: ${targets.error.message}`);
  if (scans.error) throw new Error(`Could not read scans: ${scans.error.message}`);
  if (strict && triage.error) throw new Error(`Could not read triage decisions: ${triage.error}`);
  if (strict && sub.error) throw new Error(`Could not read the branding: ${sub.error.message}`);
  // Triage is an enhancement here, as in the executive report: a failed read means "nothing triaged".
  if (triage.error) console.error("[portfolio-report] triage load failed:", triage.error);

  // One row per site, by hostname: a site monitored twice (with and without a trailing slash) is one site.
  const sites = new Map<string, string>();
  for (const t of targets.rows) {
    const host = hostOf(t.target_url);
    if (host && !sites.has(host)) sites.set(host, t.target_url);
  }

  const latest = new Map<string, { id: string; created_at: string }>();
  for (const s of (scans.data ?? []) as { id: string; target_url: string; created_at: string }[]) {
    const host = hostOf(s.target_url);
    if (host && sites.has(host) && !latest.has(host)) latest.set(host, s);
  }

  const ids = [...latest.values()].map((s) => s.id);
  const results = new Map<string, { score: number | null; findings: Finding[] }>();
  if (ids.length) {
    const { data, error } = await db.from("scan_results").select("scan_id, score, findings:results->findings").in("scan_id", ids);
    if (error) throw new Error(`Could not read scan results: ${error.message}`);
    for (const r of (data ?? []) as { scan_id: string; score: number | null; findings: Finding[] | null }[]) {
      results.set(r.scan_id, { score: typeof r.score === "number" ? r.score : null, findings: Array.isArray(r.findings) ? r.findings : [] });
    }
  }

  // The trend is an enhancement: a failed read leaves the change column blank.
  const history = await loadScoreHistory(db, ownerId, new Date(now.getTime() - TREND_DAYS * 24 * 60 * 60 * 1000), now).catch(() => null);

  const siteInputs: PortfolioSiteInput[] = [...sites.entries()].map(([host, targetUrl]) => {
    const scan = latest.get(host);
    const result = scan ? results.get(scan.id) : undefined;
    return {
      targetUrl,
      scan: scan && result ? { id: scan.id, completedAt: scan.created_at, score: result.score, findings: result.findings } : null,
      ...(history?.get(host)?.length ? { history: history.get(host) } : {}),
    };
  });

  const brand = sub.data as { brand_logo_url?: string | null; brand_name?: string | null } | null;
  const branding: ReportBranding | undefined =
    brand && (brand.brand_logo_url || brand.brand_name) ? { logoUrl: brand.brand_logo_url ?? undefined, name: brand.brand_name ?? undefined } : undefined;

  return { sites: siteInputs, triage: buildTriageIndex(triage.rows, now), branding, now };
}
