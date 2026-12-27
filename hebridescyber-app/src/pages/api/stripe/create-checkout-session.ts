import type { NextApiRequest, NextApiResponse } from "next";
import { getStripe } from "@/lib/stripeClient";
import { supabaseAdmin } from "@/lib/supabaseAdmin";
import { sessionMeetsTwoFactor } from "@/lib/sessionAssurance";
import { isSubscriptionPlan } from "@/lib/planAccess";
import { BILLING_PERIODS, PRICE_ENV, soldOnline, type BillingPeriod } from "@/lib/stripePrices";

// Creates a real Stripe Checkout Session for one of the subscription plans.
// Called by src/app/pricing/page.tsx and src/app/services/page.tsx. The
// webhook (webhook.ts) is what actually activates the subscription once
// Stripe confirms payment — this endpoint only starts the flow.
//
// STRIPE_PRICE_* must be real Price IDs from the Stripe Dashboard (Products >
// select product > copy the price's API ID, looks like "price_1AbC..."). Until
// they (and STRIPE_SECRET_KEY) are set, a customer gets a 503
// `checkout_unavailable` with words they can act on; which variable is
// missing goes to the server log, never to the browser.
//
// The scanner plans bill monthly only. The Lookout managed exposure review
// plans (docs/DEFENSIVE-ASSESSMENT-PLAN.md, "Pricing & Tiers") also bill
// quarterly and annually, one Stripe price per period. A missing price for
// the chosen plan and period is a 503, never another plan's or period's price.

const CHECKOUT_UNAVAILABLE = {
  error: "Online sign-up for this plan isn't open yet. Contact us and we'll set your account up.",
  code: "checkout_unavailable",
};

const NOT_SOLD_ONLINE = { error: "This plan isn't sold online. Contact us to talk about it.", code: "checkout_unavailable" };

const ALREADY_SUBSCRIBED = {
  error: "You already have a subscription. To change or cancel it, open Manage billing on your account page.",
  code: "already_subscribed",
};

const CHECKOUT_FAILED = { error: "We couldn't start checkout. Please try again, or contact us if it keeps happening." };

/** Stripe statuses of a subscription that is still running, or that can start charging again. */
const LIVE_STATUSES: readonly string[] = ["active", "trialing", "past_due", "unpaid", "paused"];

/**
 * Whether this account already has a running Stripe subscription. The
 * subscriptions table holds one row per account, so paying for a second one
 * would overwrite the first one's ID: both would charge the card, and nothing
 * here could show or cancel the first. Stripe is asked, not our copy of the
 * status, because a missed event leaves our copy wrong. Throws when it can't
 * be told.
 */
async function hasLiveSubscription(ownerId: string): Promise<boolean> {
  const { data, error } = await supabaseAdmin.from("subscriptions").select("stripe_subscription_id").eq("owner", ownerId).maybeSingle();
  if (error) throw new Error(`could not read the current subscription: ${error.message}`);
  const id = (data as { stripe_subscription_id: string | null } | null)?.stripe_subscription_id;
  if (!id) return false;
  try {
    return LIVE_STATUSES.includes((await getStripe().subscriptions.retrieve(id)).status);
  } catch (err) {
    if ((err as { code?: string }).code === "resource_missing") return false;
    throw err;
  }
}

/** Stripe closes a checkout page this long after it was opened. */
const CHECKOUT_LIFE_SECONDS = 24 * 60 * 60;

/**
 * Closes any checkout this account still has open. Two finished in two tabs
 * would both charge the card, which hasLiveSubscription can't see until the
 * first is paid. Throws when one can't be closed: it may just have been paid.
 */
async function closeOpenCheckouts(ownerId: string): Promise<void> {
  const { sessions } = getStripe().checkout;
  const since = Math.floor(Date.now() / 1000) - CHECKOUT_LIFE_SECONDS;
  for await (const open of sessions.list({ status: "open", created: { gte: since }, limit: 100 })) {
    if (open.client_reference_id === ownerId) await sessions.expire(open.id);
  }
}

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).end("Method Not Allowed");
  }

  const authHeader = req.headers.authorization;
  if (!authHeader?.startsWith("Bearer ")) {
    return res.status(401).json({ error: "Missing Authorization Bearer token" });
  }

  let userData: Awaited<ReturnType<typeof supabaseAdmin.auth.getUser>>["data"];
  try {
    // Both supabaseAdmin and getStripe() construct lazily — a missing env var
    // throws here rather than at import, so it's caught below instead of
    // crashing with an unhandled 500.
    const token = authHeader.slice("Bearer ".length);
    const result = await supabaseAdmin.auth.getUser(token);
    if (result.error || !result.data.user || !sessionMeetsTwoFactor(result.data.user, token)) return res.status(401).json({ error: "Invalid session" });
    userData = result.data;
  } catch {
    return res.status(401).json({ error: "Invalid session" });
  }

  const plan = req.body?.plan as unknown;
  if (!isSubscriptionPlan(plan)) {
    return res.status(400).json({ error: "Unknown plan." });
  }
  if (!soldOnline(plan)) return res.status(400).json(NOT_SOLD_ONLINE);
  // Only a missing period means monthly; null or any other value is a 400.
  const rawPeriod = (req.body?.period === undefined ? "monthly" : req.body.period) as unknown;
  const period = (BILLING_PERIODS as readonly unknown[]).includes(rawPeriod) ? (rawPeriod as BillingPeriod) : undefined;
  const priceEnv = period ? PRICE_ENV[plan][period] : undefined;
  if (!period || !priceEnv) {
    return res.status(400).json({ error: "That billing period isn't available for this plan." });
  }
  const priceId = process.env[priceEnv];
  if (!priceId) {
    console.error(`[create-checkout-session] ${priceEnv} is not set; checkout for "${plan}" (${period}) is unavailable.`);
    return res.status(503).json(CHECKOUT_UNAVAILABLE);
  }

  const siteUrl = process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";

  try {
    if (await hasLiveSubscription(userData.user.id)) return res.status(409).json(ALREADY_SUBSCRIBED);
    await closeOpenCheckouts(userData.user.id);

    const session = await getStripe().checkout.sessions.create({
      mode: "subscription",
      line_items: [{ price: priceId, quantity: 1 }],
      // Ties the Checkout Session back to the Supabase user — the webhook
      // reads this to know whose `subscriptions` row to upsert.
      client_reference_id: userData.user.id,
      customer_email: userData.user.email,
      metadata: { plan, period },
      // Also stamped onto the Subscription object itself (not just this
      // Checkout Session) — webhook.ts's customer.subscription.updated
      // handler reads sub.metadata.plan, and without this it was always
      // undefined, silently falling back to "basic" on every renewal,
      // proration, or billing-portal plan change for Pro/Agency customers.
      subscription_data: { metadata: { plan, period } },
      success_url: `${siteUrl}/dashboard?checkout=success`,
      cancel_url: `${siteUrl}/pricing?checkout=cancelled`,
    });

    return res.status(200).json({ url: session.url });
  } catch (err) {
    console.error("[create-checkout-session] Stripe error:", err);
    if (/STRIPE_SECRET_KEY/.test((err as Error).message)) return res.status(503).json(CHECKOUT_UNAVAILABLE);
    return res.status(502).json(CHECKOUT_FAILED);
  }
}
