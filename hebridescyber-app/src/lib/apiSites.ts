// The account's monitored sites as the API gives them: GET /api/v1/sites and the
// assistant's list_sites (src/lib/assistant) both read them here.
import type { SupabaseClient } from "@supabase/supabase-js";
import { readAllRows } from "./pagedRead";
import { isVerificationCurrent } from "./verificationExpiry";

type SiteRow = { id: string; target_url: string; created_at: string; criticality: string; environment: string | null; paused_at: string | null };
type ProofRow = { id: string; domain: string; verified_at: string | null; expires_at: string | null };

const hostOf = (url: string): string | null => {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return null;
  }
};

/** Throws when either read fails: an unread proof must not look like an unproved site. */
export async function loadApiSites(sb: SupabaseClient, ownerId: string) {
  const [sites, proofs] = await Promise.all([
    readAllRows<SiteRow>(() => sb.from("monitored_targets").select("id, target_url, created_at, criticality, environment, paused_at").eq("owner", ownerId)),
    readAllRows<ProofRow>(() => sb.from("verifications").select("id, domain, verified_at, expires_at").eq("owner", ownerId)),
  ]);
  if (!sites.ok) throw new Error(sites.error.message);
  if (!proofs.ok) throw new Error(proofs.error.message);
  const proved = new Set(proofs.rows.filter((p) => isVerificationCurrent(p)).map((p) => p.domain.toLowerCase()));
  return sites.rows
    .map((s) => {
      const host = hostOf(s.target_url);
      return { id: s.id, target_url: s.target_url, host, verified: host !== null && proved.has(host), paused: s.paused_at !== null, criticality: s.criticality, environment: s.environment, added_at: s.created_at };
    })
    .sort((a, b) => (a.host ?? "").localeCompare(b.host ?? "") || a.id.localeCompare(b.id));
}
