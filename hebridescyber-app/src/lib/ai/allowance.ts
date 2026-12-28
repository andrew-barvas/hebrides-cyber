// How many AI calls an account may make in a month (PL-07). Each call costs us
// money, so this is a ceiling on cost, set well above normal use: Agency's 15
// sites scanned daily make about 465. Not a feature limit, and not advertised.
// Past it, scans and drafts keep their standard wording.
import type { SupabaseClient } from "@supabase/supabase-js";
import type { SubscriptionPlan } from "../planAccess";
import { usageMonths } from "../accountUsage";

export const AI_CALLS_A_MONTH: Readonly<Record<SubscriptionPlan | "none", number>> = {
  none: 50,
  basic: 200,
  pro: 500,
  agency: 2000,
  tier_a: 2000,
  lookout_essentials: 500,
  lookout_assured: 2000,
};

export function aiCallsAllowed(sub: { plan?: string | null; status?: string | null } | null): number {
  const plan = sub?.status === "active" ? sub.plan : null;
  return plan && Object.hasOwn(AI_CALLS_A_MONTH, plan) ? AI_CALLS_A_MONTH[plan as SubscriptionPlan] : AI_CALLS_A_MONTH.none;
}

/**
 * Never throws. A count that can't be read allows the call: the hourly rate
 * limits still hold, and a customer shouldn't lose a feature to a failed read.
 */
export async function aiCallsLeft(sb: SupabaseClient, owner: string, now = new Date()): Promise<boolean> {
  try {
    const [used, sub] = await Promise.all([
      sb.rpc("account_usage", { p_owner: owner, p_month: usageMonths(now)[0] }),
      sb.from("subscriptions").select("plan, status").eq("owner", owner).maybeSingle(),
    ]);
    if (used.error || sub.error) throw new Error((used.error ?? sub.error)!.message);
    const calls = (used.data as Array<{ ai_calls: number | null }> | null)?.[0]?.ai_calls ?? 0;
    return calls < aiCallsAllowed(sub.data);
  } catch (err) {
    console.error(`[ai] could not read this month's AI calls: ${(err as Error).message}`);
    return true;
  }
}
