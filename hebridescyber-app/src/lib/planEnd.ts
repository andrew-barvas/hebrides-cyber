// A plan an admin gave someone can have a last day (migration 148), so a beta
// place or a pilot ends by itself. Nobody is charged: these plans never went
// through Stripe.
//
// The row stays 'active' through that day, so no plan check needs to know. The
// scan scheduler then marks it 'cancelled' (enqueue-scheduled-scans.ts,
// hourly) and sends one email. Only source 'admin' is ever ended here: a real
// checkout sets it to 'stripe' and clears the date.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isSubscriptionPlan, PLAN_LABELS } from "./planAccess";
import { sendPlainEmail } from "./plainEmail";

/** Today's date in the UK, as YYYY-MM-DD. */
export function ukToday(now: Date = new Date()): string {
  return now.toLocaleDateString("en-CA", { timeZone: "Europe/London", year: "numeric", month: "2-digit", day: "2-digit" });
}

/** A real calendar day written YYYY-MM-DD, today or later. */
export function isPlanEndDate(value: string, now: Date = new Date()): boolean {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const t = Date.parse(`${value}T12:00:00Z`);
  return Number.isFinite(t) && new Date(t).toISOString().slice(0, 10) === value && value >= ukToday(now);
}

/** "20 February 2027". */
export function planEndDate(day: string): string {
  return new Date(`${day}T12:00:00Z`).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });
}

/** Ends every given plan whose last day has passed, and tells each person once. How many it ended. */
export async function endFinishedPlans(db: SupabaseClient, now: Date = new Date()): Promise<number> {
  const { data, error } = await db
    .from("subscriptions")
    .update({ status: "cancelled", updated_at: now.toISOString() })
    .eq("status", "active")
    .eq("source", "admin")
    .lt("plan_ends_on", ukToday(now))
    .select("owner, plan");
  if (error) throw new Error(`could not end finished plans: ${error.message}`);
  const ended = (data ?? []) as Array<{ owner: string; plan: string | null }>;
  const untold: string[] = [];
  for (const row of ended) {
    const { data: user, error: userError } = await db.from("users").select("email").eq("id", row.owner).maybeSingle();
    if (userError) untold.push(`no email to ${row.owner}: ${userError.message}`);
    const email = (user as { email?: string | null } | null)?.email;
    if (email) await sendEndedEmail(email, row.plan);
  }
  // Their plan has ended, so the next run won't find them again: say so now.
  if (untold.length > 0) throw new Error(`plans ended, but ${untold.join("; ")}`);
  return ended.length;
}

function sendEndedEmail(email: string, plan: string | null): Promise<boolean> {
  const site = process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";
  return sendPlainEmail(
    email,
    "Your free Hebrides Cyber plan has ended",
    `Hi,

Your free time on ${isSubscriptionPlan(plan) ? `the ${PLAN_LABELS[plan]} plan` : "your plan"} has ended, so your scheduled scans and paid features have stopped. There is nothing to pay and nothing to cancel.

Your account, sites and past reports are still there. You can download your data, or ask us to delete it, from your account page: ${site}/account

If you'd like to carry on, the plans are here: ${site}/pricing

Questions, or something looks wrong? Get in touch: ${site}/contact

— Andrew & the Hebrides Cyber team`,
  );
}
