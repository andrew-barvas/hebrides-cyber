// Which Stripe price sells which plan. One list, read both ways: checkout
// turns a plan and billing period into a price, and the webhook turns the
// price on a subscription back into a plan.
//
// The webhook needs the second direction because the plan stamped on a
// subscription's metadata is the plan first bought. A change made in the
// billing portal swaps the price and leaves the metadata alone, so a customer
// who moved from Basic to Pro there would pay for Pro and keep Basic.
import type { SubscriptionPlan } from "@/lib/planAccess";

export const BILLING_PERIODS = ["monthly", "quarterly", "annual"] as const;
export type BillingPeriod = (typeof BILLING_PERIODS)[number];

/** Months between payments. */
export const PERIOD_MONTHS: Record<BillingPeriod, number> = { monthly: 1, quarterly: 3, annual: 12 };

export function isBillingPeriod(value: unknown): value is BillingPeriod {
  return (BILLING_PERIODS as readonly unknown[]).includes(value);
}

/** How often a Stripe price is paid. Null for one we don't sell; undefined when there is no price to read. */
export function billingPeriodOf(price: { recurring?: { interval: string; interval_count: number } | null } | null | undefined): BillingPeriod | null | undefined {
  if (!price?.recurring) return undefined;
  const { interval, interval_count } = price.recurring;
  const months = interval === "month" ? interval_count : interval === "year" ? interval_count * 12 : null;
  return BILLING_PERIODS.find((p) => PERIOD_MONTHS[p] === months) ?? null;
}

/** The environment variable holding each price's ID. A plan with no entry for a period isn't sold that way. */
export const PRICE_ENV: Record<SubscriptionPlan, Partial<Record<BillingPeriod, string>>> = {
  basic: { monthly: "STRIPE_PRICE_BASIC" },
  pro: { monthly: "STRIPE_PRICE_PRO" },
  agency: { monthly: "STRIPE_PRICE_AGENCY" },
  tier_a: { monthly: "STRIPE_PRICE_TIER_A" },
  lookout_essentials: {
    monthly: "STRIPE_PRICE_LOOKOUT_ESSENTIALS_MONTHLY",
    quarterly: "STRIPE_PRICE_LOOKOUT_ESSENTIALS_QUARTERLY",
    annual: "STRIPE_PRICE_LOOKOUT_ESSENTIALS_ANNUAL",
  },
  lookout_assured: {
    monthly: "STRIPE_PRICE_LOOKOUT_ASSURED_MONTHLY",
    quarterly: "STRIPE_PRICE_LOOKOUT_ASSURED_QUARTERLY",
    annual: "STRIPE_PRICE_LOOKOUT_ASSURED_ANNUAL",
  },
};

/**
 * Plans the owner has decided not to sell online. Their prices stay in PRICE_ENV
 * so the webhook still recognises one already being paid.
 */
const NOT_SOLD_ONLINE: readonly SubscriptionPlan[] = ["tier_a"];

export const soldOnline = (plan: SubscriptionPlan): boolean => !NOT_SOLD_ONLINE.includes(plan);

/** The billing periods each plan sold online can be bought for now: those with a price set. None until Stripe itself is set up. */
export function openForCheckout(): Partial<Record<SubscriptionPlan, BillingPeriod[]>> {
  const ready = Boolean(process.env.STRIPE_SECRET_KEY);
  return Object.fromEntries(
    (Object.keys(PRICE_ENV) as SubscriptionPlan[]).filter(soldOnline).map((plan) => [plan, BILLING_PERIODS.filter((period) => ready && Boolean(process.env[PRICE_ENV[plan][period] ?? ""]))]),
  );
}

/** The plan a price sells, or undefined for a price we don't know. */
export function planForPriceId(priceId: string | null | undefined): SubscriptionPlan | undefined {
  if (!priceId) return undefined;
  for (const plan of Object.keys(PRICE_ENV) as SubscriptionPlan[]) {
    if (Object.values(PRICE_ENV[plan]).some((env) => process.env[env] === priceId)) return plan;
  }
  return undefined;
}
