// Each site's newest completed scan, however many scans the account has run
// since. Reading "the newest 500 scans" and picking from those loses the sites
// that are scanned less often, and they then look as if they never were.
import type { SupabaseClient } from "@supabase/supabase-js";
import { hostOf } from "./findingLifecycle";
import { readAllRows, type ReadError } from "./pagedRead";

export type LatestScan = { id: string; target_url: string; created_at: string };
export type LatestScans = { ok: true; /** Newest first. */ byHost: Map<string, LatestScan> } | { ok: false; error: ReadError };

/**
 * By hostname, in lower case. The view (migration 184) has one row for each
 * address as it was typed, and one site can have several: with and without a
 * trailing slash, say.
 */
export async function latestScanOfEachSite(sb: SupabaseClient, ownerId: string): Promise<LatestScans> {
  const read = await readAllRows<LatestScan>(() => sb.from("latest_scans").select("id, target_url, created_at").eq("owner", ownerId).eq("status", "completed"));
  if (!read.ok) return read;
  const byHost = new Map<string, LatestScan>();
  for (const scan of read.rows.sort((a, b) => (a.created_at < b.created_at ? 1 : a.created_at > b.created_at ? -1 : 0))) {
    const host = hostOf(scan.target_url);
    if (host && !byHost.has(host)) byHost.set(host, scan);
  }
  return { ok: true, byHost };
}
