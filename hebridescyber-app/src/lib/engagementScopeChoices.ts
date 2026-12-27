// The sites an analyst can pick for an Exploit engagement's scope: the
// customer's websites on the asset register whose ownership proof is current,
// except any they marked as not to be tested.
// Only a shortcut for typing. Adding one still goes through applyScopeChanges,
// which checks the proof again, and the scope keeps its own copy of the name.
import type { SupabaseClient } from "@supabase/supabase-js";
import { failure, type EngagementResult } from "./engagements";
import { readAllRows } from "./pagedRead";
import { isOffLimits, type OwnershipMark } from "./assetRegister/ownershipState";
import { isVerificationCurrent, type VerificationTimes } from "./verificationExpiry";

export type ScopeChoice = { host: string; name: string | null };

export async function loadScopeChoices(admin: SupabaseClient, ownerId: string, now: Date = new Date()): Promise<EngagementResult<ScopeChoice[]>> {
  const [sites, proofs] = await Promise.all([
    readAllRows<{ id: string; asset_key: string; display_name: string | null; ownership_mark: OwnershipMark | null }>(() => admin.from("assets").select("id, asset_key, display_name, ownership_mark").eq("owner", ownerId).eq("kind", "web_host").neq("status", "retired")),
    readAllRows<VerificationTimes & { id: string; domain: string }>(() => admin.from("verifications").select("id, domain, verified_at, expires_at").eq("owner", ownerId)),
  ]);
  if (!sites.ok) return failure(sites.error);
  if (!proofs.ok) return failure(proofs.error);
  const confirmed = new Set(proofs.rows.filter((p) => isVerificationCurrent(p, now)).map((p) => p.domain.toLowerCase()));
  return { status: "ok", data: sites.rows.filter((s) => confirmed.has(s.asset_key) && !isOffLimits(s.ownership_mark)).map((s) => ({ host: s.asset_key, name: s.display_name })).sort((a, b) => a.host.localeCompare(b.host)) };
}
