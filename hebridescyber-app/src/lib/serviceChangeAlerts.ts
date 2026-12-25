// Tells the owner when a scan sees a service or a piece of software that none
// of the site's recent scans saw: a database port opened by mistake, a CMS
// nobody expected. Sent after each completed scan (scanExecution.ts), through
// the same channels and to the same plans as attackSurfaceMonitor.ts.
//
// Once per change without a table to record it: this scan is compared with the
// scans that started before it, and the next scan will have this one among
// those. The costs of that: a message no channel accepted isn't retried (the
// change is still in the history on the Assets page), and two scans of one
// site running at the same moment could each send it.
//
// Only what appeared is sent. Something missing may just not have answered, so
// "gone" is left to the history. Never throws: the scan is already complete.
import type { SupabaseClient } from "@supabase/supabase-js";
import { deliverNotice, loadOwner } from "./attackSurfaceMonitor";
import { escapeHtml } from "./email";
import { hostOf } from "./findingLifecycle";
import { firstSeenServices, loadEvidence, type FirstSeen, type ScanEvidence } from "./siteChanges";
import { forPublicLog } from "./publicLog";

/** Earlier scans of the site to compare with. */
const COMPARED_SCANS = 5;
/** How far back to look for a deep port scan when none of those had one. */
const DEEP_SEARCH = 60;
const MAX_LISTED = 10;

const WHY =
  "If you didn't expect one of these, find out who added it. A service left open to the internet, or software nobody knows about, is an easy way in. If you did, there is nothing to do.";

export function serviceChangeNotice(site: string, seen: FirstSeen, siteUrl: string) {
  const items = [...seen.ports.map((p) => `Port ${p.port} (${p.service}) answers from the internet`), ...seen.software.map((s) => `${s} is running on the site`)];
  const listed = items.slice(0, MAX_LISTED);
  if (items.length > listed.length) listed.push(`…and ${items.length - listed.length} more in the change history`);
  const title = `New service or software seen on ${site}`;
  const dashboardUrl = `${siteUrl}/dashboard/assets/changes`;
  const p = (text: string) => `<p style="margin:0 0 12px;font-size:14px;line-height:1.5;">${text}</p>`;
  const html = `
    <div style="font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;max-width:600px;margin:0 auto;color:#111827;">
      <h2 style="margin:0 0 8px;font-size:20px;">${escapeHtml(title)}</h2>
      ${p("Your latest scan saw these for the first time in recent scans.")}
      <ul style="margin:0 0 12px;padding-left:20px;font-size:14px;line-height:1.5;">${listed.map((i) => `<li>${escapeHtml(i)}</li>`).join("")}</ul>
      ${p(escapeHtml(WHY))}
      <p style="margin:16px 0 0;font-size:13px;"><a href="${dashboardUrl}">See the change history</a></p>
    </div>
  `;
  return { title, subject: title, html, lines: [...listed, WHY], dashboardUrl };
}

export type ServiceChangeResult = { seen: FirstSeen | null; delivered: boolean; errors: string[] };

export async function sendServiceChangeAlerts(
  supabase: SupabaseClient,
  ownerId: string,
  scanId: string,
  targetUrl: string,
  current: ScanEvidence,
  opts: { siteUrl?: string } = {}
): Promise<ServiceChangeResult> {
  const result: ServiceChangeResult = { seen: null, delivered: false, errors: [] };
  try {
    const host = hostOf(targetUrl);
    if (!host) return result;
    // Only scans that started before this one: two that overlap would otherwise each take the other for history, and neither would tell anyone.
    const self = await supabase.from("scans").select("created_at").eq("id", scanId).maybeSingle();
    if (self.error || !self.data) throw new Error(`could not load this scan: ${self.error?.message ?? "not found"}`);
    const { data, error } = await supabase
      .from("scans")
      .select("id, target_url, created_at")
      .eq("owner", ownerId)
      .eq("status", "completed")
      .neq("id", scanId)
      .lt("created_at", (self.data as { created_at: string }).created_at)
      .or(`target_url.ilike.*://${host},target_url.ilike.*://${host}/*,target_url.ilike.*://${host}:*`)
      .order("created_at", { ascending: false })
      .limit(DEEP_SEARCH);
    if (error) throw new Error(`could not load earlier scans: ${error.message}`);
    const ids = ((data ?? []) as Array<{ id: string; target_url: string }>).filter((s) => hostOf(s.target_url) === host).map((s) => s.id);
    if (ids.length === 0) return result;
    const load = async (scanIds: string[]): Promise<ScanEvidence[]> => {
      const evidence = await loadEvidence(supabase, scanIds);
      if (!evidence.ok) throw new Error(`could not load earlier results: ${evidence.error.message}`);
      return scanIds.flatMap((id) => evidence.byScan.get(id) ?? []);
    };
    const earlier = await load(ids.slice(0, COMPARED_SCANS));
    // A run of quick scans would leave nothing to compare a deep one with, and
    // what it found would count as known from then on without anyone being told.
    const isDeep = (e: ScanEvidence) => e.networkExposure?.status === "completed" && Boolean(e.networkExposure.ports?.length);
    if (isDeep(current) && !earlier.some(isDeep) && ids.length > COMPARED_SCANS) earlier.push(...(await load(ids.slice(COMPARED_SCANS))).filter(isDeep).slice(0, 1));

    const seen = firstSeenServices(current, earlier);
    if (seen.ports.length === 0 && seen.software.length === 0) return result;
    const { owner, email, wants } = await loadOwner(supabase, ownerId);
    if (!wants("new_services")) return result;

    result.seen = seen;
    const siteUrl = opts.siteUrl ?? process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";
    const sent = await deliverNotice(supabase, owner, email, serviceChangeNotice(host, seen, siteUrl));
    result.delivered = sent.delivered;
    result.errors.push(...sent.errors);
  } catch (err) {
    result.errors.push((err as Error).message);
  }
  // Workers' logs are public: name the scan, not the site.
  for (const message of result.errors) console.error(`[serviceChangeAlerts] scan ${scanId}: ${forPublicLog(message)}`);
  return result;
}
