// What happens when a card fails (migration 126). The plan stays on for
// GRACE_DAYS, so an expired card doesn't switch off someone's monitoring
// before they have read the email. One email when it fails, one if it lapses.
//
// The row stays 'active' while grace_until is ahead, which is why no plan
// check needs to know about any of this. The scan scheduler ends it
// (enqueue-scheduled-scans.ts, hourly). If that doesn't run, the customer
// keeps their plan a little longer, never loses it early.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isSubscriptionPlan, PLAN_LABELS } from "./planAccess";
import { sendPlainEmail } from "./plainEmail";
import { recordNotice } from "./notices";

/** The owner's decision (OT-107). */
export const GRACE_DAYS = 7;
const DAY_MS = 24 * 60 * 60 * 1000;

type Row = { owner: string; plan: string | null };
export type StartedGrace = Row & { until: string };

/**
 * Starts the grace period and says so, or answers null when there is nothing
 * to start: Stripe reports one failure in two events and again on each retry,
 * and only the first finds an active row with no date on it. Throws when the
 * write failed, so the webhook asks Stripe to send the event again.
 */
export async function startGrace(db: SupabaseClient, stripeSubscriptionId: string, now: Date = new Date()): Promise<StartedGrace | null> {
  const until = new Date(now.getTime() + GRACE_DAYS * DAY_MS).toISOString();
  const { data, error } = await db
    .from("subscriptions")
    .update({ grace_until: until, updated_at: now.toISOString() })
    .eq("stripe_subscription_id", stripeSubscriptionId)
    .eq("status", "active")
    .is("grace_until", null)
    .select("owner, plan");
  if (error) throw new Error(`could not start the grace period: ${error.message}`);
  const row = ((data ?? []) as Row[])[0];
  if (!row) return null;
  await recordNotice(db, { owner: row.owner, kind: "billing", title: `Your payment didn't go through. Your plan carries on until ${graceDate(until)}`, path: "/account" });
  return { ...row, until };
}

/** Ends every grace period that has run out, and tells each customer once. How many it ended. */
export async function lapseExpiredGrace(db: SupabaseClient, now: Date = new Date()): Promise<number> {
  const { data, error } = await db
    .from("subscriptions")
    .update({ status: "past_due", updated_at: now.toISOString() })
    .eq("status", "active")
    .lte("grace_until", now.toISOString())
    .select("owner, plan");
  if (error) throw new Error(`could not end grace periods: ${error.message}`);
  const lapsed = (data ?? []) as Row[];
  const untold: string[] = [];
  for (const row of lapsed) {
    await recordNotice(db, { owner: row.owner, kind: "billing", title: "Your payment didn't go through, so your scans have paused", path: "/account" });
    const { data: user, error: userError } = await db.from("users").select("email").eq("id", row.owner).maybeSingle();
    if (userError) untold.push(`no email to ${row.owner}: ${userError.message}`);
    const email = (user as { email?: string | null } | null)?.email;
    if (email && !(await sendLapsedEmail(email, row.plan))) untold.push(`the email to ${row.owner} was refused`);
  }
  // Their plan has ended, so the next run won't find them again: say so now.
  if (untold.length > 0) throw new Error(`grace periods ended, but ${untold.join("; ")}`);
  return lapsed.length;
}

export function graceDate(until: string): string {
  return new Date(until).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "Europe/London" });
}

const siteUrl = () => process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";
const planName = (plan: string | null) => (isSubscriptionPlan(plan) ? `the ${PLAN_LABELS[plan]} plan` : "your plan");

export function sendPaymentFailedEmail(email: string, plan: string | null, until: string): Promise<boolean> {
  return sendPlainEmail(
    email,
    "Your Hebrides Cyber payment didn't go through",
    `Hi,

We couldn't take your payment for ${planName(plan)}.

Nothing has changed yet. Your scans and paid features carry on until ${graceDate(until)}. If the payment hasn't gone through by then, they'll pause.

To fix it, open Manage billing and update your card: ${siteUrl()}/account

If something looks wrong, get in touch: ${siteUrl()}/contact

— Andrew & the Hebrides Cyber team`,
  );
}

function sendLapsedEmail(email: string, plan: string | null): Promise<boolean> {
  return sendPlainEmail(
    email,
    "Your Hebrides Cyber scans have paused",
    `Hi,

Your payment for ${planName(plan)} still hasn't gone through, so your scheduled scans and paid features have paused.

Your sites, past reports and settings are all still there. Everything starts again once the payment goes through.

To fix it, open Manage billing and update your card: ${siteUrl()}/account

If you meant to stop, or something looks wrong, get in touch: ${siteUrl()}/contact

— Andrew & the Hebrides Cyber team`,
  );
}
