// What each plan includes, in one place. The scan schedule (scanCadence.ts),
// the revenue figures (revenueMetrics.ts) and the pricing page read this
// table, so an offer can't say one thing and the product do another.
// Which features a plan unlocks is planAccess.ts's job, not this file's.
//
// The site limit has one copy: the database function monitored_targets_cap(),
// which row security uses. tests/db/entitlements.db.test.ts fails when the two
// disagree, so changing a limit takes this file and a migration together.
// Prices describe the offer; what a customer is charged is set in Stripe.
import type { SubscriptionPlan } from "./planAccess";
import type { BillingPeriod } from "./stripePrices";

export type Entitlement = {
  /** Sites the account may monitor. */
  monitoredSites: number;
  /** Days between scheduled scans of one site. */
  scanIntervalDays: number;
  /** Published monthly price, or null when there isn't a single one. */
  priceGbpPerMonth: number | null;
};

export const ENTITLEMENTS: Readonly<Record<SubscriptionPlan, Entitlement>> = {
  basic: { monitoredSites: 1, scanIntervalDays: 7, priceGbpPerMonth: 20 },
  pro: { monitoredSites: 3, scanIntervalDays: 1, priceGbpPerMonth: 35 },
  agency: { monitoredSites: 15, scanIntervalDays: 1, priceGbpPerMonth: 75 },
  // Includes Agency, so it has Agency's limits. The price is agreed each time.
  tier_a: { monitoredSites: 15, scanIntervalDays: 1, priceGbpPerMonth: null },
  // Site limits approved in OT-42, to be reviewed after the first pilot.
  // Lookout bills by month, quarter or year, so there's no one monthly price.
  lookout_essentials: { monitoredSites: 3, scanIntervalDays: 1, priceGbpPerMonth: null },
  lookout_assured: { monitoredSites: 10, scanIntervalDays: 1, priceGbpPerMonth: null },
};

/** The free trial (trial.ts): this plan's features, for fewer sites and a set number of days. */
export const TRIAL = { plan: "pro", days: 14, monitoredSites: 1 } as const satisfies { plan: SubscriptionPlan; days: number; monitoredSites: number };

/** Sites this subscription may monitor: its plan's number, or a trial's. */
export function sitesAllowed(plan: SubscriptionPlan, source?: string | null): number {
  return source === "trial" ? TRIAL.monitoredSites : ENTITLEMENTS[plan].monitoredSites;
}

/** What Lookout costs for each way of paying, in pounds. */
export const LOOKOUT_PRICES_GBP: Readonly<Record<"lookout_essentials" | "lookout_assured", Record<BillingPeriod, number>>> = {
  lookout_essentials: { monthly: 149, quarterly: 399, annual: 1490 },
  lookout_assured: { monthly: 299, quarterly: 799, annual: 2990 },
};

/** The published price of a plan for one way of paying, in pounds. Null when there isn't one. */
export function priceGbp(plan: SubscriptionPlan, period: BillingPeriod): number | null {
  if (plan === "lookout_essentials" || plan === "lookout_assured") return LOOKOUT_PRICES_GBP[plan][period];
  return period === "monthly" ? ENTITLEMENTS[plan].priceGbpPerMonth : null;
}

/** One figure for every plan, keyed by plan. */
export function perPlan<K extends keyof Entitlement>(key: K): Record<SubscriptionPlan, Entitlement[K]> {
  return Object.fromEntries(Object.entries(ENTITLEMENTS).map(([plan, e]) => [plan, e[key]])) as Record<SubscriptionPlan, Entitlement[K]>;
}

export function sitesLabel(plan: SubscriptionPlan): string {
  const n = ENTITLEMENTS[plan].monitoredSites;
  return n === 1 ? "1 monitored site" : `Up to ${n} monitored sites`;
}

export function cadenceLabel(plan: SubscriptionPlan): string {
  const days = ENTITLEMENTS[plan].scanIntervalDays;
  return days === 1 ? "Daily automated scans" : days === 7 ? "Weekly automated scans" : `Automated scans every ${days} days`;
}

export function priceLabel(plan: SubscriptionPlan): string {
  const price = ENTITLEMENTS[plan].priceGbpPerMonth;
  return price === null ? "Contact us" : `£${price}/mo`;
}
