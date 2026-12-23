// Free-tier scan cap: an account with no active subscription gets exactly
// one scan, ever. This is a cost-control measure (each scan burns real
// compute, third-party API calls, and — if Azure OpenAI is configured —
// tokens), distinct from rateLimit.ts's per-hour abuse throttle; the two are
// independent and both apply.
import type { SupabaseClient } from "@supabase/supabase-js";

export const FREE_SCANS_ALLOWED = 1;
/** Scans a free account may start, failed ones included. */
export const FREE_SCAN_ATTEMPTS = 3;

/**
 * True when `ownerId` has no active subscription AND has already used their
 * free scan. A scan stuck at 'pending' (awaiting domain verification) never
 * ran, so it doesn't count.
 *
 * A failed scan gave the customer nothing, so it doesn't use up the free scan:
 * a new customer whose first scan failed on our side was otherwise told to pay
 * without ever seeing a result. It did cost a run, though, so an account gets
 * FREE_SCAN_ATTEMPTS starts in all, for a site that fails every time.
 */
export async function isFreeTierExhausted(supabaseAdmin: SupabaseClient, ownerId: string): Promise<boolean> {
  const { data: user } = await supabaseAdmin.from("users").select("is_admin").eq("id", ownerId).maybeSingle();
  if (user?.is_admin) return false;

  const { data: sub } = await supabaseAdmin
    .from("subscriptions")
    .select("status")
    .eq("owner", ownerId)
    .maybeSingle();

  if (sub?.status === "active") return false;

  const started = () => supabaseAdmin.from("scans").select("id", { count: "exact", head: true }).eq("owner", ownerId).neq("status", "pending");
  const [all, failed] = await Promise.all([started(), started().eq("status", "failed")]);
  // An unreadable count of failures counts as none, so the answer is never looser than before.
  const startedCount = all.count ?? 0;
  return startedCount - (failed.count ?? 0) >= FREE_SCANS_ALLOWED || startedCount >= FREE_SCAN_ATTEMPTS;
}

export const FREE_TIER_EXHAUSTED_MESSAGE =
  "You've used your free scan. Subscribe to a plan to run more — see /pricing.";
