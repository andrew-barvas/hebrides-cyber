// Plan checks for features sold on Pro and Agency. The one place that
// decides whether a subscription grants a tier, so every gate agrees:
// - only an ACTIVE subscription counts. The Stripe webhook marks a lapsed or
//   cancelled subscription `past_due`/`cancelled` and leaves `plan` as it
//   was, so a gate reading `plan` alone kept paid features switched on for
//   accounts that had stopped paying;
// - admins are exempt, as everywhere else;
// - the tiers nest upward: Agency includes everything Pro has, and Tier A
//   (the top tier, which unlocks the opt-in offensive scanning suite) includes
//   everything Agency and Pro have.
// - the Lookout managed exposure review plans (docs/DEFENSIVE-ASSESSMENT-PLAN.md)
//   sit beside the scanner tiers: Essentials grants Pro features and Assured
//   grants Agency features (the plan's proposal, pending OT-42). Neither grants
//   Tier A, so neither can unlock the offensive profile.
import type { SupabaseClient } from "@supabase/supabase-js";

/** "basic" is any paid plan. */
export type PlanTier = "basic" | "pro" | "agency" | "tier_a";

/**
 * Every `subscriptions.plan` value a checkout, the webhook or an admin may
 * write. One list, so a new plan can't be accepted in one place and dropped
 * in another.
 */
export const SUBSCRIPTION_PLANS = ["basic", "pro", "agency", "tier_a", "lookout_essentials", "lookout_assured"] as const;
export type SubscriptionPlan = (typeof SUBSCRIPTION_PLANS)[number];

export function isSubscriptionPlan(value: unknown): value is SubscriptionPlan {
  return typeof value === "string" && (SUBSCRIPTION_PLANS as readonly string[]).includes(value);
}

/** Customer-facing name of each plan, for emails and billing display. */
export const PLAN_LABELS: Record<SubscriptionPlan, string> = {
  basic: "Basic",
  pro: "Pro",
  agency: "Agency",
  tier_a: "Tier A",
  lookout_essentials: "Lookout Essentials",
  lookout_assured: "Lookout Assured",
};

/** The Lookout managed exposure review plans, as opposed to the scanner plans. */
export function isLookoutPlan(plan: string | null | undefined): plan is "lookout_essentials" | "lookout_assured" {
  return plan === "lookout_essentials" || plan === "lookout_assured";
}

type SubscriptionRow = { plan?: string | null; status?: string | null } | null | undefined;

/**
 * Pure: the scan profile a job may actually run for this owner. Lookout is
 * sold as a review that sends only `exposure`-profile traffic (terms §2 and
 * the traffic disclosure, OT-43), but its plans satisfy the Pro tier, so
 * without this a Lookout customer's stored profile could ask for `full`.
 * Only ever lowers: `safe` and `exposure` pass through (a bundle over
 * `exposure` can only switch tools off), anything else becomes `exposure`.
 * Admins and scanner plans are unaffected.
 */
export function profileAllowedForPlan<P extends string>(profile: P, sub: SubscriptionRow, isAdmin: boolean): P | "exposure" {
  if (isAdmin || !sub || sub.status !== "active" || !isLookoutPlan(sub.plan)) return profile;
  return profile === "safe" || profile === "exposure" ? profile : "exposure";
}

// Each tier's set of satisfying `plan` values, highest-inclusive-downward. A
// plan satisfies a required tier when it appears in that tier's set.
const PLANS_FOR_TIER: Record<PlanTier, readonly SubscriptionPlan[]> = {
  basic: ["basic", "pro", "agency", "tier_a", "lookout_essentials", "lookout_assured"],
  pro: ["pro", "agency", "tier_a", "lookout_essentials", "lookout_assured"],
  agency: ["agency", "tier_a", "lookout_assured"],
  tier_a: ["tier_a"],
};

/** The `plan` values that satisfy `tier`, for queries that filter on `plan`. */
export function plansFor(tier: PlanTier): readonly string[] {
  return PLANS_FOR_TIER[tier];
}

/**
 * Pure: does this plan satisfy the tier? Ignores status, so callers that have
 * already checked the subscription is active (or are admins) use this rather
 * than comparing plan strings, which leave Tier A out.
 */
export function planIncludes(plan: string | null | undefined, tier: PlanTier): boolean {
  return Boolean(plan) && (PLANS_FOR_TIER[tier] as readonly string[]).includes(plan as string);
}

/** Pure: does this subscription row grant the tier? */
export function subscriptionGrants(sub: SubscriptionRow, tier: PlanTier): boolean {
  if (!sub || sub.status !== "active") return false;
  return planIncludes(sub.plan, tier);
}

/**
 * "error" when the plan could not be read, so a route can answer 500 rather
 * than tell a paying customer to upgrade. Either way the feature stays shut.
 */
export async function planGate(supabaseAdmin: SupabaseClient, ownerId: string, tier: PlanTier): Promise<"ok" | "denied" | "error"> {
  const [subRes, userRes] = await Promise.all([
    supabaseAdmin.from("subscriptions").select("plan, status").eq("owner", ownerId).maybeSingle(),
    supabaseAdmin.from("users").select("is_admin").eq("id", ownerId).maybeSingle(),
  ]);
  if ((userRes.data as { is_admin?: boolean } | null)?.is_admin) return "ok";
  if (subRes.error || userRes.error) return "error";
  return subscriptionGrants(subRes.data as SubscriptionRow, tier) ? "ok" : "denied";
}

export type PlanGateResult = "ok" | "denied" | "error";

/**
 * planGate() for many accounts in two reads, with the same answers: an admin
 * is "ok", and a plan that couldn't be read is "error", never "denied".
 */
export async function planGates(supabaseAdmin: SupabaseClient, ownerIds: readonly string[]): Promise<(ownerId: string, tier: PlanTier) => PlanGateResult> {
  if (ownerIds.length === 0) return () => "denied";
  const [subRes, userRes] = await Promise.all([
    supabaseAdmin.from("subscriptions").select("owner, plan, status").in("owner", [...ownerIds]),
    supabaseAdmin.from("users").select("id, is_admin").in("id", [...ownerIds]),
  ]);
  const admins = new Set(((userRes.data ?? []) as Array<{ id: string; is_admin: boolean | null }>).filter((u) => u.is_admin).map((u) => u.id));
  const subs = new Map<string, SubscriptionRow[]>();
  for (const s of (subRes.data ?? []) as Array<{ owner: string; plan: string | null; status: string | null }>) subs.set(s.owner, [...(subs.get(s.owner) ?? []), s]);
  return (ownerId, tier) => {
    if (admins.has(ownerId)) return "ok";
    const own = subs.get(ownerId) ?? [];
    // Two rows for one account is the error planGate's maybeSingle() gives.
    if (subRes.error || userRes.error || own.length > 1) return "error";
    return subscriptionGrants(own[0], tier) ? "ok" : "denied";
  };
}

export async function hasPlanAccess(supabaseAdmin: SupabaseClient, ownerId: string, tier: PlanTier): Promise<boolean> {
  return (await planGate(supabaseAdmin, ownerId, tier)) === "ok";
}

export function hasProAccess(supabaseAdmin: SupabaseClient, ownerId: string): Promise<boolean> {
  return hasPlanAccess(supabaseAdmin, ownerId, "pro");
}

export function hasAgencyAccess(supabaseAdmin: SupabaseClient, ownerId: string): Promise<boolean> {
  return hasPlanAccess(supabaseAdmin, ownerId, "agency");
}

/**
 * Tier A is the top tier that unlocks the opt-in offensive scanning suite
 * (the `offensive` scan profile). It is necessary but NOT sufficient on its
 * own: an offensive scan also requires a current per-scan authorization record
 * (offensive_scan_authorizations) and a verified domain — see
 * run-queued-scan-jobs.ts. This only answers "is the owner on Tier A".
 */
export function hasTierAAccess(supabaseAdmin: SupabaseClient, ownerId: string): Promise<boolean> {
  return hasPlanAccess(supabaseAdmin, ownerId, "tier_a");
}
