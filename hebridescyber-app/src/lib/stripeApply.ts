// Sets up in Stripe what stripeSetup.ts finds missing, so the owner doesn't
// have to click through Stripe's pages: prices that don't exist yet, webhook
// events that are off, and plan changes on the billing page.
//
// It only adds. It never changes or removes a price, an address or a setting
// that is already on, and pressing it twice makes nothing twice: each price is
// found again by its lookup key. A new price sells nothing until its ID is saved
// as a setting on the site, which stays the owner's step.
//
// It doesn't make a webhook address. Stripe shows a new one's signing secret
// once, and we have nowhere safe to put it.
import type Stripe from "stripe";
import { PLAN_LABELS, type SubscriptionPlan } from "./planAccess";
import { priceGbp } from "./entitlements";
import { STRIPE_EVENTS, judgePrice, money, webhookAddress } from "./stripeSetup";
import { PERIOD_MONTHS, PRICE_ENV, soldOnline, type BillingPeriod } from "./stripePrices";

export type StripeApplied = {
  /** What was added, in words. */
  made: string[];
  /** Settings to save on the site: name to price ID. Not secret. */
  settings: Record<string, string>;
  /** What couldn't be done, and why. */
  problems: string[];
};
type Env = Record<string, string | undefined>;

export const lookupKey = (plan: SubscriptionPlan, period: BillingPeriod) => `hebridescyber_${plan}_${period}`;

const idOf = (x: string | { id: string }) => (typeof x === "string" ? x : x.id);

async function productFor(stripe: Stripe, plan: SubscriptionPlan): Promise<string> {
  const id = `hebridescyber_${plan}`;
  try {
    await stripe.products.retrieve(id);
    return id;
  } catch (err) {
    if ((err as { code?: string }).code !== "resource_missing") throw err;
  }
  await stripe.products.create({ id, name: `Hebrides Cyber ${PLAN_LABELS[plan]}` });
  return id;
}

async function addPrice(stripe: Stripe, plan: SubscriptionPlan, period: BillingPeriod, setting: string, out: StripeApplied): Promise<void> {
  const pounds = priceGbp(plan, period);
  if (pounds === null) return;
  const key = lookupKey(plan, period);
  const found = (await stripe.prices.list({ lookup_keys: [key], active: true, limit: 1 })).data[0];
  if (found) {
    const wrong = judgePrice(plan, period, found);
    if (wrong) throw new Error(`${wrong}. Archive it in Stripe, then press this again`);
    out.settings[setting] = found.id;
    return;
  }
  const months = PERIOD_MONTHS[period];
  const price = await stripe.prices.create({
    product: await productFor(stripe, plan),
    currency: "gbp",
    unit_amount: pounds * 100,
    recurring: months === 12 ? { interval: "year", interval_count: 1 } : { interval: "month", interval_count: months },
    lookup_key: key,
    nickname: `${PLAN_LABELS[plan]}, ${period}`,
  });
  out.settings[setting] = price.id;
  out.made.push(`${PLAN_LABELS[plan]}, ${period}: ${money(pounds * 100, "gbp")}`);
}

async function addEvents(stripe: Stripe, env: Env, out: StripeApplied): Promise<void> {
  const address = webhookAddress(env);
  const ours = (await stripe.webhookEndpoints.list({ limit: 100 })).data.filter((e) => e.url === address);
  const endpoint = ours.find((e) => e.status === "enabled");
  if (!endpoint) throw new Error(`add or turn on the webhook address ${address} in Stripe yourself, because its secret has to be saved as STRIPE_WEBHOOK_SECRET`);
  const on = endpoint.enabled_events;
  const missing = Object.keys(STRIPE_EVENTS).filter((e) => !on.includes("*") && !on.includes(e));
  if (missing.length === 0) return;
  await stripe.webhookEndpoints.update(endpoint.id, { enabled_events: [...on, ...missing] as Stripe.WebhookEndpointUpdateParams.EnabledEvent[] });
  out.made.push(`Webhook events turned on: ${missing.join(", ")}`);
}

/** Lets customers do on Stripe's billing page what we send them there to do. */
async function openPortal(stripe: Stripe, env: Env, out: StripeApplied): Promise<void> {
  const config = (await stripe.billingPortal.configurations.list({ is_default: true, limit: 1 })).data[0];
  if (!config) throw new Error("save the customer portal settings in Stripe once, then press this again");
  const { subscription_update, subscription_cancel, payment_method_update } = config.features;
  const features: Stripe.BillingPortal.ConfigurationUpdateParams.Features = {};
  const words: string[] = [];
  if (!payment_method_update.enabled) {
    features.payment_method_update = { enabled: true };
    words.push("update their card");
  }
  if (!subscription_cancel.enabled) {
    features.subscription_cancel = { enabled: true, mode: "at_period_end" };
    words.push("cancel at the end of what they've paid for");
  }
  if (!subscription_update.enabled) {
    // The scanner plans only: someone on Lookout talks to us about changing it.
    const byProduct = new Map<string, string[]>();
    for (const plan of ["basic", "pro", "agency"] as const) {
      const id = env[PRICE_ENV[plan].monthly ?? ""];
      if (!id) continue;
      const price = await stripe.prices.retrieve(id);
      if (judgePrice(plan, "monthly", price)) continue;
      const product = idOf(price.product as string | { id: string });
      byProduct.set(product, [...(byProduct.get(product) ?? []), id]);
    }
    if (byProduct.size > 0) {
      features.subscription_update = {
        enabled: true,
        default_allowed_updates: ["price"],
        proration_behavior: "create_prorations",
        products: [...byProduct].map(([product, prices]) => ({ product, prices })),
      };
      words.push("change between Basic, Pro and Agency");
    }
  }
  if (words.length === 0) return;
  await stripe.billingPortal.configurations.update(config.id, { features });
  out.made.push(`Customers can now ${words.join(", and ")} on the billing page`);
}

export async function applyStripeSetup(stripe: Stripe, env: Env = process.env): Promise<StripeApplied> {
  const out: StripeApplied = { made: [], settings: {}, problems: [] };
  const attempt = async (what: string, work: () => Promise<void>) => {
    try {
      await work();
    } catch (err) {
      console.error(`[stripe-setup] ${what}:`, (err as Error).message);
      out.problems.push(`${what}: ${(err as Error).message}`);
    }
  };
  // One at a time: a plan's prices share a product, which the first one makes.
  for (const plan of (Object.keys(PRICE_ENV) as SubscriptionPlan[]).filter(soldOnline)) {
    for (const [period, setting] of Object.entries(PRICE_ENV[plan]) as [BillingPeriod, string][]) {
      if (!env[setting]) await attempt(`${PLAN_LABELS[plan]}, ${period}`, () => addPrice(stripe, plan, period, setting, out));
    }
  }
  await attempt("Webhook events", () => addEvents(stripe, env, out));
  await attempt("Billing page", () => openPortal(stripe, env, out));
  return out;
}
