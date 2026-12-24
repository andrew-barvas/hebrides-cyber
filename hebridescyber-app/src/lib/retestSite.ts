// The site a finding is retested on: its scan profile, bundle and window. Read by
// the route that queues a retest and again by the worker that runs it, so a site
// changed in between is held to what it says now.
import type { SupabaseClient } from "@supabase/supabase-js";
import type { RetestBundle, RetestTarget } from "./findingRetest";

export type RetestSite = { target: RetestTarget | null; bundle: RetestBundle };

export async function loadRetestSite(sb: SupabaseClient, ownerId: string, targetUrl: string): Promise<{ ok: true; site: RetestSite } | { ok: false; error: { message: string } }> {
  const { data: target, error } = await sb
    .from("monitored_targets")
    .select("scan_profile, scan_bundle_id, scan_window_start, scan_window_end, scan_window_tz")
    .eq("owner", ownerId)
    .eq("target_url", targetUrl)
    .maybeSingle();
  if (error) return { ok: false, error };
  let bundle: RetestBundle = null;
  if (target?.scan_bundle_id) {
    const read = await sb.from("scan_bundles").select("base_profile, tool_overrides").eq("id", target.scan_bundle_id).maybeSingle();
    if (read.error) return { ok: false, error: read.error };
    bundle = read.data as RetestBundle;
  }
  return { ok: true, site: { target: target as RetestTarget | null, bundle } };
}
