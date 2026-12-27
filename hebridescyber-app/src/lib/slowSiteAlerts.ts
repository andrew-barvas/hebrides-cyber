// Tells the owner when a site has become much slower to show its main content.
// Sent after a completed scan, through the same channels and to the same plans
// as the other alerts about a site (attackSurfaceMonitor.ts).
//
// One visit can be slow for reasons that have nothing to do with the site, so
// it takes two in a row, against what the scans before them usually measured
// (slowedDown in siteHealth.ts). It speaks once per slowdown without a table to
// record it, so a message no channel accepted isn't tried again; the report
// still shows the numbers. Never throws: the scan is already complete.
import type { SupabaseClient } from "@supabase/supabase-js";
import { deliverNotice, loadOwner, type OwnerNotice } from "./attackSurfaceMonitor";
import { earlierScansOfSite } from "./earlierScans";
import { hostOf } from "./findingLifecycle";
import { forPublicLog } from "./publicLog";
import { siteNotice } from "./serviceChangeAlerts";
import { formatMs, samePage, slowedDown, type SiteHealth } from "./siteHealth";

const COMPARED_SCANS = 20;
const WHY =
  "Common causes are a large new image, a new outside script, or a busy server. The scan's Site health section shows what the page loaded. This is about how quickly the page loads, not a security problem, and it doesn't change your score.";

export function slowSiteNotice(site: string, scanId: string, slow: { nowMs: number; usualMs: number }, siteUrl: string): OwnerNotice {
  return siteNotice("slow_site", `${site} is loading more slowly`, "Your last two scans waited much longer than usual for the page's main content.", [`Now ${formatMs(slow.nowMs)}`, `Usually about ${formatMs(slow.usualMs)}`], WHY, siteUrl, {
    path: `/dashboard/scans/${encodeURIComponent(scanId)}`,
    text: "Open the scan",
  });
}

export async function sendSlowSiteAlert(supabase: SupabaseClient, ownerId: string, scanId: string, targetUrl: string, health: SiteHealth | undefined, opts: { siteUrl?: string } = {}): Promise<{ delivered: boolean; errors: string[] }> {
  const result = { delivered: false, errors: [] as string[] };
  try {
    const host = hostOf(targetUrl);
    const now = health?.speed?.largestPaintMs ?? null;
    if (!host || now === null) return result;
    // Another page of the same site has its own usual speed.
    const ids = (await earlierScansOfSite(supabase, ownerId, scanId, host, COMPARED_SCANS)).filter((s) => samePage(s.target_url, targetUrl)).map((s) => s.id);
    if (ids.length === 0) return result;
    const { data, error } = await supabase.from("scan_results").select("scan_id, largest:results->playwright->siteHealth->speed->largestPaintMs").in("scan_id", ids);
    if (error) throw new Error(`could not load earlier speeds: ${error.message}`);
    const byScan = new Map(((data ?? []) as Array<{ scan_id: string; largest: unknown }>).map((r) => [r.scan_id, r.largest]));
    const slow = slowedDown(now, ids.map((id) => byScan.get(id)).filter((v): v is number => typeof v === "number"));
    if (!slow) return result;
    const { owner, email, wants } = await loadOwner(supabase, ownerId);
    if (!wants("slow_site")) return result;
    const sent = await deliverNotice(supabase, owner, email, slowSiteNotice(host, scanId, slow, opts.siteUrl ?? process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk"));
    result.delivered = sent.delivered;
    result.errors.push(...sent.errors);
  } catch (err) {
    result.errors.push((err as Error).message);
  }
  // Workers' logs are public: name the scan, not the site.
  for (const message of result.errors) console.error(`[slowSiteAlerts] scan ${scanId}: ${forPublicLog(message)}`);
  return result;
}
