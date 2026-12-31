import { activeTestingEnabled } from "@/lib/activeTesting";
import type { NextApiRequest, NextApiResponse } from "next";
import type Stripe from "stripe";
import { buffer } from "node:stream/consumers";
import { cancelReason } from "@/lib/cancelReasons";
import { getStripe } from "@/lib/stripeClient";
import { supabaseAdmin } from "@/lib/supabaseAdmin";
import { PLAN_LABELS, isLookoutPlan, isSubscriptionPlan, type SubscriptionPlan } from "@/lib/planAccess";
import { billingPeriodOf, isBillingPeriod, planForPriceId, type BillingPeriod } from "@/lib/stripePrices";
import { sendPaymentFailedEmail, startGrace } from "@/lib/paymentGrace";
import { sendPlainEmail } from "@/lib/plainEmail";
import { startMonitoring, type MonitoringResult } from "@/lib/startMonitoring";
import { recordNotice } from "@/lib/notices";

export const config = {
  api: { bodyParser: false },
};

// ─── Helpers ──────────────────────────────────────────────────────────────────

async function isAlreadyProcessed(eventId: string): Promise<boolean> {
  // Every downstream write in this handler is an upsert/update keyed on a
  // stable id, so processing an event twice is harmless — but silently
  // dropping one isn't. If this check itself fails (including supabaseAdmin's
  // lazy client failing to construct), fail open: treat it as unprocessed and
  // let the handler run rather than crashing this request unhandled.
  try {
    const { data } = await supabaseAdmin
      .from("audit_logs")
      .select("id")
      .eq("resource_id", eventId)
      .eq("resource_type", "stripe_event")
      .maybeSingle();
    return !!data;
  } catch (err) {
    console.error("[stripe webhook] idempotency check failed, proceeding anyway:", err);
    return false;
  }
}

/**
 * Throws when a write failed, so the event is answered with a 500 and Stripe
 * sends it again. A Supabase client reports a failed write in its result
 * rather than throwing, and an ignored one here means a customer who has paid
 * and has no plan.
 */
function mustSucceed(what: string, { error }: { error: { message: string } | null }): void {
  if (error) throw new Error(`could not ${what}: ${error.message}`);
}

async function markProcessed(
  eventId: string,
  action: string,
  extra?: { actor?: string | null; actorEmail?: string | null; metadata?: Record<string, unknown> }
) {
  await supabaseAdmin.from("audit_logs").insert({
    action,
    resource_type: "stripe_event",
    resource_id: eventId,
    actor: extra?.actor ?? null,
    // Whoever pays is the account, so its own activity log shows the event.
    ...(extra?.actor ? { owner: extra.actor } : {}),
    // admin/audit.ts's search UI filters on actor_email — populate it here
    // too (from the caller's already-fetched profile, where available)
    // rather than leaving Stripe-originated entries unsearchable by that
    // filter while everything else in the log is.
    actor_email: extra?.actorEmail ?? null,
    metadata: extra?.metadata ?? null,
  });
}

/**
 * subscription.updated/payment_failed/subscription.deleted only carry a
 * stripe_subscription_id, not the owner directly — this resolves both owner
 * and email in one query so those audit_logs entries stay attributable
 * (checkout.completed gets this for free, already has `owner` in scope).
 * For the audit entry a failed read only loses the name: answering 500 would
 * have Stripe send an old event again later, over a newer one. `strict` throws.
 */
async function lookupSubscriptionOwner(stripeSubscriptionId: string, { strict = false } = {}): Promise<{ owner: string | null; email: string | null }> {
  const { data: sub, error } = await supabaseAdmin
    .from("subscriptions")
    .select("owner")
    .eq("stripe_subscription_id", stripeSubscriptionId)
    .maybeSingle();
  if (strict) mustSucceed("read whose subscription it is", { error });
  if (!sub?.owner) return { owner: null, email: null };

  // Two queries, not an embed: subscriptions.owner references auth.users,
  // not public.users, so there's no FK path for PostgREST to follow a
  // subscriptions.select("owner, users(email)")-style embed through.
  const { data: profile, error: profileError } = await supabaseAdmin.from("users").select("email").eq("id", sub.owner).maybeSingle();
  if (strict) mustSucceed("read who to email", { error: profileError });
  return { owner: sub.owner, email: profile?.email ?? null };
}

/**
 * The subscription as Stripe has it now. Events can arrive late, out of order
 * or again after a retry, so the copy inside one may be old news: a failed
 * payment since paid, or a plan since cancelled.
 */
function currentSubscription(id: string): Promise<Stripe.Subscription> {
  return getStripe().subscriptions.retrieve(id);
}

/** Statuses a subscription never comes back from. */
const ENDED: readonly string[] = ["canceled", "incomplete_expired"];
/** Statuses that mean a payment is still owed. */
const OWING: readonly string[] = ["past_due", "unpaid"];

/** Whether it was sent. False when email isn't configured, so it isn't recorded as sent. */
async function sendWelcomeEmail(email: string, plan: SubscriptionPlan, monitoring: MonitoringResult): Promise<boolean> {
  const siteUrl = process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";
  const text = isLookoutPlan(plan) ? lookoutWelcome(PLAN_LABELS[plan], siteUrl) : scannerWelcome(PLAN_LABELS[plan], siteUrl, monitoring);
  return sendPlainEmail(email, `Welcome to Hebrides Cyber — ${PLAN_LABELS[plan]} Plan`, text);
}

/** Starts the grace period for a failed payment, with one email however many events report it. */
async function paymentFailed(stripeSubscriptionId: string): Promise<void> {
  // Read first: grace starts once, so a failure after it would lose the email for good.
  const { email } = await lookupSubscriptionOwner(stripeSubscriptionId, { strict: true });
  const grace = await startGrace(supabaseAdmin, stripeSubscriptionId);
  if (!grace) return;
  if (email) await sendPaymentFailedEmail(email, grace.plan, grace.until);
}

// What happens next depends on whether they had proved a site before paying:
// if so its scans are already set up, and if not that is the one step left.
function scannerWelcome(planLabel: string, siteUrl: string, { status, added }: MonitoringResult): string {
  const next =
    added.length > 0
      ? `Your scans are set up. We'll scan ${added.join(", ")} automatically, starting within a day.${status === "at_limit" ? " Your plan's monitored sites are now all in use, so not every site you've proved is included." : ""} ${activeTestingEnabled() ? "Scheduled scans send test attack input, as our terms explain. " : ""}To stop scanning a site or choose lighter checks: ${siteUrl}/dashboard/assets`
      : status === "monitored" || status === "at_limit"
        ? `Your monitored sites are here: ${siteUrl}/dashboard/assets`
        : `To start your scans, prove a site is yours. We'll then scan it automatically: ${siteUrl}/dashboard/assets`;
  return `Hi,

Thanks for subscribing to the Hebrides Cyber ${planLabel} plan.

${next}

Your scan history is here: ${siteUrl}/dashboard/scans

To change or cancel your plan, open Manage billing here: ${siteUrl}/account

If you have any questions, get in touch: ${siteUrl}/contact

— Andrew & the Hebrides Cyber team`;
}

// Lookout starts with people, not a scan: nothing is checked until the
// onboarding call has agreed the scope and each domain is verified
// (docs/DEFENSIVE-ASSESSMENT-PLAN.md, "Service Workflow"), so the scanner
// welcome's "first scan within 24 hours" would be untrue.
function lookoutWelcome(planLabel: string, siteUrl: string): string {
  return `Hi,

Thanks for subscribing to ${planLabel}, the Hebrides Cyber managed exposure review.

We'll be in touch to book your onboarding call, where we agree which domains and public IP addresses are in scope. Nothing is checked until that scope is agreed and each domain has been verified as yours.

Before the call, you can add and verify your domains here: ${siteUrl}/dashboard/assets

Lookout is not a penetration test: there is no exploitation and no test payloads.

If you have any questions, get in touch: ${siteUrl}/contact

— Andrew & the Hebrides Cyber team`;
}

// ─── Handler ──────────────────────────────────────────────────────────────────

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).end();
  }

  const sig = req.headers["stripe-signature"];
  const rawBody = await buffer(req);

  let event: Stripe.Event;
  try {
    if (!sig || !process.env.STRIPE_WEBHOOK_SECRET) {
      throw new Error("Missing Stripe signature or webhook secret");
    }
    event = getStripe().webhooks.constructEvent(rawBody, sig, process.env.STRIPE_WEBHOOK_SECRET);
  } catch (err) {
    console.error("[stripe webhook] signature verification failed:", err);
    return res.status(400).send(`Webhook Error: ${(err as Error).message}`);
  }

  // Idempotency guard — skip already-processed events.
  if (await isAlreadyProcessed(event.id)) {
    return res.status(200).json({ received: true, skipped: true });
  }

  try {
    switch (event.type) {

      case "checkout.session.completed": {
        const session = event.data.object as Stripe.Checkout.Session;
        const owner = session.client_reference_id;
        if (!owner) break;

        // Validate the plan from metadata — never default to "basic" if absent,
        // which would silently activate the wrong plan for Pro/Agency/Lookout
        // checkouts. SUBSCRIPTION_PLANS (planAccess.ts) is the one list.
        const rawPlan = session.metadata?.plan;
        const plan = isSubscriptionPlan(rawPlan) ? rawPlan : undefined;

        if (plan === undefined) {
          // Unresolvable plan — audit the gap and bail. The session is genuine
          // (Stripe verified it), but we can't determine which tier to activate.
          // Ops can replay the event once the plan is known.
          console.error(
            "[stripe webhook] checkout.session.completed: plan could not be determined for owner",
            owner,
            "session",
            session.id,
            "— raw metadata.plan was:",
            rawPlan,
          );
          await markProcessed(event.id, "stripe.checkout.completed", {
            actor: owner,
            metadata: { plan: null, plan_missing: true },
          });
          break;
        }

        let currentPeriodEnd: string | null = null;
        let stripeSubscriptionId: string | null = null;
        const chosen = session.metadata?.period;
        let billingPeriod: BillingPeriod | null = isBillingPeriod(chosen) ? chosen : null;
        if (typeof session.subscription === "string") {
          stripeSubscriptionId = session.subscription;
          const sub = await currentSubscription(session.subscription);
          if (ENDED.includes(sub.status)) {
            // Cancelled before this event got here. Switching the plan on now
            // would leave it on for good, with nothing charging for it.
            await markProcessed(event.id, "stripe.checkout.completed", { actor: owner, metadata: { plan, subscription_ended: true } });
            break;
          }
          currentPeriodEnd = new Date(sub.current_period_end * 1000).toISOString();
          const paid = billingPeriodOf(sub.items?.data[0]?.price);
          if (paid !== undefined) billingPeriod = paid;
        }

        const stripeCustomerId = typeof session.customer === "string" ? session.customer : null;

        const saved = await supabaseAdmin.from("subscriptions").upsert(
          {
            owner,
            stripe_customer_id: stripeCustomerId,
            stripe_subscription_id: stripeSubscriptionId,
            plan,
            status: "active",
            grace_until: null,
            // A real checkout always supersedes a prior admin plan override, and its end date.
            source: "stripe",
            plan_ends_on: null,
            current_period_end: currentPeriodEnd,
            billing_period: billingPeriod,
            updated_at: new Date().toISOString(),
          },
          { onConflict: "owner" }
        );
        mustSucceed("save the subscription", saved);

        // Mirror stripe_customer_id onto users table for portal lookups.
        if (stripeCustomerId) {
          await supabaseAdmin
            .from("users")
            .update({ stripe_customer_id: stripeCustomerId })
            .eq("id", owner);
        }

        // Sites proved before paying start being scanned now (SC-13). Throws on
        // failure, so Stripe sends the event again; everything here can repeat.
        const monitoring = await startMonitoring(supabaseAdmin, owner, { via: "checkout" });

        // Send welcome email (once per user — flag prevents duplicates on retry).
        const { data: profile, error: profileError } = await supabaseAdmin
          .from("users")
          .select("email, onboarding_email_sent")
          .eq("id", owner)
          .maybeSingle();

        if (profileError) console.error("[stripe] no welcome email, as the account couldn't be read:", profileError.message);

        if (profile && !profile.onboarding_email_sent) {
          if (await sendWelcomeEmail(profile.email, plan, monitoring)) {
            await recordNotice(supabaseAdmin, { owner, kind: "billing", title: `Your ${PLAN_LABELS[plan]} plan has started`, path: "/account" });
            await supabaseAdmin.from("users").update({ onboarding_email_sent: true }).eq("id", owner);
          }
        }

        await markProcessed(event.id, "stripe.checkout.completed", {
          actor: owner,
          metadata: { plan, period: session.metadata?.period ?? null },
        });
        break;
      }

      case "customer.subscription.updated": {
        const sub = await currentSubscription((event.data.object as Stripe.Subscription).id);
        // The price first: the metadata still names the plan first bought after
        // a change in the billing portal (stripePrices.ts).
        const rawPlan = sub.metadata?.plan;
        const plan = planForPriceId(sub.items?.data[0]?.price?.id) ?? (isSubscriptionPlan(rawPlan) ? rawPlan : undefined);
        const period = billingPeriodOf(sub.items?.data[0]?.price);
        const status = sub.status === "active" ? "active"
          : sub.status === "past_due" ? "past_due"
          : sub.status === "canceled" ? "cancelled"
          : "inactive";

        // When plan metadata is absent or unrecognised, update ONLY status and
        // current_period_end — never default to "basic", which would silently
        // downgrade a Pro/Agency/Tier-A customer on renewal or proration.
        // Omitting plan/source means the existing values are preserved.
        // A payment that failed doesn't change the status here: the plan stays
        // on until the grace period ends (paymentGrace.ts).
        const updatePayload: Record<string, unknown> = {
          ...(status === "past_due" ? {} : { status, grace_until: null }),
          current_period_end: new Date(sub.current_period_end * 1000).toISOString(),
          updated_at: new Date().toISOString(),
          // Read from the price, so a change made in the billing portal counts.
          ...(period === undefined ? {} : { billing_period: period }),
        };
        if (plan !== undefined) {
          updatePayload.plan = plan;
          // A real subscription update with a known plan supersedes a prior
          // admin plan override.
          updatePayload.source = "stripe";
        }

        mustSucceed("update the subscription", await supabaseAdmin.from("subscriptions").update(updatePayload).eq("stripe_subscription_id", sub.id));
        if (status === "past_due") await paymentFailed(sub.id);

        {
          const { owner, email } = await lookupSubscriptionOwner(sub.id);
          await markProcessed(event.id, "stripe.subscription.updated", {
            actor: owner,
            actorEmail: email,
            metadata: { plan: plan ?? null, plan_missing: plan === undefined, status },
          });
        }
        break;
      }

      case "invoice.payment_failed": {
        const invoice = event.data.object as Stripe.Invoice;
        const subId = typeof invoice.subscription === "string" ? invoice.subscription : null;
        if (!subId) break;

        // Not when it has been paid since: the grace period would run out on a
        // customer who owes nothing.
        if (OWING.includes((await currentSubscription(subId)).status)) await paymentFailed(subId);

        {
          const { owner, email } = await lookupSubscriptionOwner(subId);
          await markProcessed(event.id, "stripe.payment_failed", { actor: owner, actorEmail: email });
        }
        break;
      }

      case "customer.subscription.deleted": {
        const sub = event.data.object as Stripe.Subscription;
        mustSucceed(
          "mark the subscription cancelled",
          await supabaseAdmin.from("subscriptions").update({ status: "cancelled", grace_until: null, updated_at: new Date().toISOString() }).eq("stripe_subscription_id", sub.id)
        );

        {
          const { owner, email } = await lookupSubscriptionOwner(sub.id);
          await markProcessed(event.id, "stripe.subscription.deleted", { actor: owner, actorEmail: email, metadata: { cancel_reason: cancelReason(sub.cancellation_details) } });
        }
        break;
      }

      default:
        console.log(`[stripe webhook] unhandled event type: ${event.type}`);
    }
  } catch (err) {
    console.error("[stripe webhook] handler error:", err);
    return res.status(500).json({ error: "Internal error processing webhook" });
  }

  return res.status(200).json({ received: true });
}
