// Is Stripe set up the way the site expects? Asked of Stripe itself, for the
// admin Overview. Most of this is chosen on Stripe's own pages, where a missed
// tick shows no error: the customer just pays and nothing happens here.
//
// Read-only: stripeApply.ts makes what is missing. It never says payments are ready: only a real purchase shows that.
import type Stripe from "stripe";
import { priceGbp } from "./entitlements";
import type { LaunchCheck } from "./exploitReadiness";
import { PLAN_LABELS, type SubscriptionPlan } from "./planAccess";
import { PRICE_ENV, billingPeriodOf, soldOnline, type BillingPeriod } from "./stripePrices";

/** Every event the webhook acts on, and what goes wrong without it. */
export const STRIPE_EVENTS: Record<string, string> = {
  "checkout.session.completed": "someone who pays gets no plan",
  "customer.subscription.updated": "a customer who has paid after a failed card is still paused, and a change of plan never reaches us",
  "invoice.payment_failed": "a failed card may go unnoticed",
  "customer.subscription.deleted": "a cancelled plan stays on for nothing",
};

type Env = Record<string, string | undefined>;
type Answer = Pick<LaunchCheck, "status" | "detail">;
const done = (detail: string): Answer => ({ status: "done", detail });
const todo = (detail: string): Answer => ({ status: "todo", detail });

/** A question for Stripe. One it wouldn't answer is neither done nor wrong. */
async function ask(what: string, question: () => Promise<Answer>): Promise<Answer> {
  try {
    return await question();
  } catch (err) {
    console.error(`[stripe-setup] could not check ${what}:`, (err as Error).message);
    return { status: "unknown", detail: `Stripe didn't answer: ${(err as Error).message}` };
  }
}

export const money = (amount: number | null, currency: string) =>
  amount === null ? "no fixed amount" : new Intl.NumberFormat("en-GB", { style: "currency", currency, minimumFractionDigits: amount % 100 === 0 ? 0 : 2 }).format(amount / 100);

function judgeEndpoint(endpoint: Stripe.WebhookEndpoint | undefined, address: string): Answer {
  if (!endpoint) return todo(`Add an endpoint for exactly ${address}`);
  return endpoint.status === "enabled" ? done(address) : todo(`Stripe has switched off ${address}. Turn it back on.`);
}

function judgeEvents(endpoint: Stripe.WebhookEndpoint | undefined): Answer {
  const sent = endpoint?.status === "enabled" ? endpoint.enabled_events : [];
  const missing = Object.entries(STRIPE_EVENTS).filter(([name]) => !sent.includes("*") && !sent.includes(name));
  if (missing.length === 0) return done(`All ${Object.keys(STRIPE_EVENTS).length} events are on.`);
  return todo(`Turn on ${missing.map(([name, harm]) => `${name} (without it, ${harm})`).join("; ")}.`);
}

/** What is wrong with a price, or null when it matches our pricing page. */
export function judgePrice(plan: SubscriptionPlan, period: BillingPeriod, price: Stripe.Price): string | null {
  const charged = money(price.unit_amount, price.currency);
  const shown = priceGbp(plan, period);
  if (!price.active) return `the ${period} price is archived in Stripe`;
  if (price.currency !== "gbp") return `the ${period} price is in ${price.currency.toUpperCase()}, not pounds`;
  if (billingPeriodOf(price) !== period) return `the ${period} price isn't charged ${period === "annual" ? "yearly" : period}`;
  if (shown !== null && price.unit_amount !== shown * 100) return `Stripe charges ${charged}, and our pricing page says ${money(shown * 100, "gbp")}`;
  return null;
}

async function checkPlan(stripe: Stripe, plan: SubscriptionPlan, env: Env): Promise<Answer> {
  const problems: string[] = [];
  const right: string[] = [];
  for (const [period, name] of Object.entries(PRICE_ENV[plan]) as [BillingPeriod, string][]) {
    const id = env[name];
    if (!id) {
      problems.push(`it can't be bought ${period} until ${name} is set`);
      continue;
    }
    const price = await stripe.prices.retrieve(id);
    const problem = judgePrice(plan, period, price);
    if (problem) problems.push(problem);
    else right.push(`${money(price.unit_amount, price.currency)} ${period}`);
  }
  const good = right.length > 0 ? `Right: ${right.join(", ")}.` : "";
  return problems.length === 0 ? done(good) : todo(`To fix: ${problems.join("; ")}. ${good}`.trim());
}

function judgePortal(config: Stripe.BillingPortal.Configuration | undefined): Answer {
  if (!config) return todo("Save the customer portal settings in Stripe once. Until then Manage billing doesn't open.");
  const { subscription_update, subscription_cancel, payment_method_update } = config.features;
  const cant = [
    !payment_method_update.enabled && "update their card",
    !subscription_update.enabled && "change plan",
    !subscription_cancel.enabled && "cancel",
  ].filter(Boolean);
  return cant.length === 0 ? done("Customers can update their card, change plan and cancel.") : todo(`Customers can't ${cant.join(" or ")} there. We send them to that page to do it.`);
}

/** Where Stripe sends its events. */
export const webhookAddress = (env: Env) => `${env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk"}/api/stripe/webhook`;

export async function stripeSetup(getStripe: () => Stripe, env: Env = process.env): Promise<LaunchCheck[]> {
  const key = env.STRIPE_SECRET_KEY;
  const mode = { id: "mode", label: "Stripe takes real payments" };
  if (!key) return [{ ...mode, ...todo("Set STRIPE_SECRET_KEY. Nothing can be bought until then.") }];

  const stripe = getStripe();
  const address = webhookAddress(env);
  let endpoint: Stripe.WebhookEndpoint | undefined;
  const plans = (Object.keys(PRICE_ENV) as SubscriptionPlan[]).filter(soldOnline);

  const [reached, portal, ...prices] = await Promise.all([
    ask("the webhook address", async () => {
      const ours = (await stripe.webhookEndpoints.list({ limit: 100 })).data.filter((e) => e.url === address);
      endpoint = ours.find((e) => e.status === "enabled") ?? ours[0];
      return judgeEndpoint(endpoint, address);
    }),
    ask("the customer portal", async () => judgePortal((await stripe.billingPortal.configurations.list({ is_default: true, limit: 1 })).data[0])),
    ...plans.map((plan) => ask(`the ${plan} price`, () => checkPlan(stripe, plan, env))),
  ]);

  return [
    { ...mode, ...(/^[a-z]+_live_/.test(key) ? done("Live mode.") : todo("Test mode: no real money is taken.")) },
    { id: "endpoint", label: "Stripe knows where to tell us", ...reached },
    { id: "events", label: "Stripe tells us everything we need", ...(reached.status === "unknown" ? reached : judgeEvents(endpoint)) },
    { id: "secret", label: "We can check a message is really from Stripe", ...(env.STRIPE_WEBHOOK_SECRET ? done("The signing secret is set. Only a delivered event shows it's the right one.") : todo("Set STRIPE_WEBHOOK_SECRET. Every event is refused until then.")) },
    { id: "portal", label: "Manage billing works for customers", ...portal },
    ...plans.map((plan, i) => ({ id: `plan_${plan}`, label: `${PLAN_LABELS[plan]} price`, ...prices[i] })),
  ];
}
