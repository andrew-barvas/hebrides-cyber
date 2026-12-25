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
 * Free scans used up, from an account's scans past `pending` and how many of
 * those failed. A failed one isn't counted until FREE_SCAN_ATTEMPTS is reached.
 */
export function freeScansUsed(started: number, failed: number): number {
  return started >= FREE_SCAN_ATTEMPTS ? Math.max(started - failed, FREE_SCANS_ALLOWED) : started - failed;
}

/**
 * True when `ownerId` has no active subscription AND has already used their
 * free scan. A scan stuck at 'pending' (awaiting domain verification) never
 * ran, so it doesn't count.
 *
 * A failed scan gave the customer nothing, so it doesn't use up the free scan:
 * a new customer whose first scan failed on our side was otherwise told to pay
 * without ever seeing a result. It did cost a run, though, so an account gets
 * FREE_SCAN_ATTEMPTS starts in all, for a site that fails every time.
 *
 * Throws when the plan or the scan count can't be read: a guess either way tells
 * a paying customer to subscribe, or gives scans away.
 */
export async function isFreeTierExhausted(supabaseAdmin: SupabaseClient, ownerId: string): Promise<boolean> {
  const { data: user, error: userError } = await supabaseAdmin.from("users").select("is_admin").eq("id", ownerId).maybeSingle();
  if (userError) throw new Error(`Could not read the account: ${userError.message}`);
  if (user?.is_admin) return false;

  const { data: sub, error: subError } = await supabaseAdmin
    .from("subscriptions")
    .select("status")
    .eq("owner", ownerId)
    .maybeSingle();

  if (subError) throw new Error(`Could not read the subscription: ${subError.message}`);
  if (sub?.status === "active") return false;

  const started = () => supabaseAdmin.from("scans").select("id", { count: "exact", head: true }).eq("owner", ownerId).neq("status", "pending");
  const [all, failed] = await Promise.all([started(), started().eq("status", "failed")]);
  if (all.error) throw new Error(`Could not count scans: ${all.error.message}`);
  // An unreadable count of failures counts as none, so the answer is never looser than before.
  return freeScansUsed(all.count ?? 0, failed.count ?? 0) >= FREE_SCANS_ALLOWED;
}

export const FREE_TIER_EXHAUSTED_MESSAGE =
  "You have no free scans left. Subscribe to a plan to run more (see /pricing), or contact us if your scan didn't finish.";
