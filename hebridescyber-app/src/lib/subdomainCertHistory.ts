// Which hosts each reported certificate was ever seen on, from a site's stored
// scans. subdomainCerts.ts asks when a host doesn't answer: only a certificate
// that host has served can still be on it, so only that finding must stay open.
// Stored results are kept for a year (cleanup-retention.ts), so a host silent
// for longer than that no longer holds anything open.
import type { SupabaseClient } from "@supabase/supabase-js";
import { hostOf } from "./findingLifecycle";
import { chunk, readAllRows } from "./pagedRead";
import type { PastCert } from "./scanners/subdomainCerts";

/** Null when the history couldn't be read, which is not the same as there being none. */
export async function pastCertHosts(supabase: SupabaseClient, ownerId: string, targetUrl: string): Promise<PastCert[] | null> {
  try {
    const host = hostOf(targetUrl);
    const scans = await readAllRows<{ id: string; target_url: string }>(() => supabase.from("scans").select("id, target_url").eq("owner", ownerId));
    if (!host || !scans.ok) return null;

    const past: PastCert[] = [];
    for (const ids of chunk(scans.rows.filter((s) => hostOf(s.target_url) === host).map((s) => s.id))) {
      const results = await readAllRows<{ id: string; issues: PastCert[] | null }>(() =>
        supabase.from("scan_results").select("id, issues:results->subdomainCerts->issues").in("scan_id", ids)
      );
      if (!results.ok) return null;
      for (const row of results.rows) {
        for (const issue of row.issues ?? []) past.push({ certName: issue.certName, hosts: issue.hosts });
      }
    }
    return past;
  } catch {
    return null;
  }
}
