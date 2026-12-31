// The free trial (CO-02): Pro for one proved website, with no card. One an
// account and one a website; migration 158 keeps that, even when two start at
// once, and 160 remembers the website for a year if the account is deleted.
// The plan row is an ordinary active one with source 'trial', so every
// plan check works as it is, and planEnd.ts ends it after its last day.
//
// Behind TRIALS_ENABLED, off by default. Switching it off stops new trials;
// ones already running carry on to their last day.
import type { SupabaseClient } from "@supabase/supabase-js";
import { loadOffLimits } from "./assetRegister/ownershipStore";
import { logAuditEvent } from "./audit";
import { isMissingSchemaError } from "./dbErrors";
import { TRIAL } from "./entitlements";
import { readAllRows } from "./pagedRead";
import { PLAN_LABELS } from "./planAccess";
import { planEndDate, ukToday } from "./planEndDate";
import { sendPlainEmail } from "./plainEmail";
import { ownerDomain } from "./scanners/registrableDomain";
import { startMonitoring } from "./startMonitoring";
import { isVerificationCurrent } from "./verificationExpiry";
import { recordNotice } from "./notices";

const REMIND_DAYS_BEFORE = 3;
/** How long a website is remembered after its trial starts, as /privacy says. start_trial() uses the same number. */
export const TRIAL_SITE_RETENTION_DAYS = 365;

export function trialsOffered(env: Record<string, string | undefined> = process.env): boolean {
  return env.TRIALS_ENABLED === "true";
}

const addDays = (day: string, n: number) => new Date(Date.parse(`${day}T12:00:00Z`) + n * 86_400_000).toISOString().slice(0, 10);

/** The last day of a trial started now, UK time: today and then the full number of days. */
export function trialLastDay(now: Date = new Date()): string {
  return addDays(ukToday(now), TRIAL.days);
}

/** What counts as one website: www.shop.example and blog.shop.example are the same one. */
export function trialSiteKey(host: string): string {
  return (ownerDomain(host) ?? host.trim()).toLowerCase();
}

export type TrialOffer = { available: false } | { available: true; days: number; sites: string[] };

/** What this account can start. Throws when it can't be read. */
export async function loadTrial(db: SupabaseClient, owner: string): Promise<TrialOffer> {
  const [user, sub, proofs, offLimits] = await Promise.all([
    db.from("users").select("is_admin").eq("id", owner).maybeSingle(),
    db.from("subscriptions").select("id").eq("owner", owner).maybeSingle(),
    readAllRows<{ id: string; domain: string; verified_at: string | null; expires_at: string | null }>(() => db.from("verifications").select("id, domain, verified_at, expires_at").eq("owner", owner)),
    loadOffLimits(db, owner),
  ]);
  if (user.error) throw new Error(`could not read the account: ${user.error.message}`);
  if (sub.error) throw new Error(`could not read the subscription: ${sub.error.message}`);
  if (!proofs.ok) throw new Error(`could not read proofs: ${proofs.error.message}`);
  if (!offLimits.ok) throw new Error(`could not read ownership marks: ${offLimits.error.message}`);
  // Admins need no plan. A subscription row stays when a plan ends.
  if ((user.data as { is_admin?: boolean } | null)?.is_admin || sub.data) return { available: false };
  const marked = new Set(offLimits.rows.map((a) => a.asset_key));
  const sites = proofs.rows.filter((p) => isVerificationCurrent(p)).map((p) => p.domain.toLowerCase()).filter((d) => !marked.has(d));
  return { available: true, days: TRIAL.days, sites: sites.sort() };
}

export type StartTrialResult =
  | { status: "started"; endsOn: string; /** False when its scans still have to be set up. */ monitored: boolean }
  | { status: "had_plan" | "site_used" | "not_proved" };

/** Throws when it couldn't be read or saved. */
export async function startTrial(db: SupabaseClient, owner: string, domain: string, now: Date = new Date()): Promise<StartTrialResult> {
  const offer = await loadTrial(db, owner);
  if (!offer.available) return { status: "had_plan" };
  if (!offer.sites.includes(domain)) return { status: "not_proved" };

  const endsOn = trialLastDay(now);
  const { data, error } = await db.rpc("start_trial", { p_owner: owner, p_site: trialSiteKey(domain), p_plan: TRIAL.plan, p_ends_on: endsOn });
  if (error) throw new Error(`could not start the trial: ${error.message}`);
  if (data === "had_plan" || data === "site_used") return { status: data };
  if (data !== "started") throw new Error("could not start the trial: unexpected answer");

  await logAuditEvent(db, { actorId: owner, ownerId: owner, action: "trial.started", resourceType: "subscription", resourceId: owner, metadata: { domain, ends_on: endsOn } });
  try {
    return { status: "started", endsOn, monitored: (await startMonitoring(db, owner, { via: "trial", domain })).status === "monitored" };
  } catch (err) {
    console.error("[trial] started, but its site could not be added:", (err as Error).message);
    return { status: "started", endsOn, monitored: false };
  }
}

/** The nightly clean-up: forgets websites whose trial started over a year ago (migration 160). */
export async function deleteOldTrialSites(db: SupabaseClient, now: Date = new Date()): Promise<{ deleted: number; error: string | null }> {
  const cutoff = new Date(now.getTime() - TRIAL_SITE_RETENTION_DAYS * 86_400_000).toISOString();
  const { data, error } = await db.from("trial_sites").delete().lt("started_at", cutoff).select("site_hash");
  if (error) return { deleted: 0, error: isMissingSchemaError(error) ? null : error.message };
  return { deleted: (data ?? []).length, error: null };
}

/**
 * One email to each person whose trial ends within three days. How many were
 * sent. Errors name no customer: the job's log is public.
 */
export async function remindEndingTrials(db: SupabaseClient, now: Date = new Date()): Promise<number> {
  const today = ukToday(now);
  const { data, error } = await db.from("trials").select("owner, ends_on").is("reminded_at", null).gte("ends_on", today).lt("ends_on", addDays(today, REMIND_DAYS_BEFORE + 1));
  // The workers can run this in the minutes before migration 158 is applied.
  if (error && isMissingSchemaError(error)) return 0;
  if (error) throw new Error(`could not read ending trials: ${error.message}`);
  let sent = 0;
  let failed = 0;
  for (const trial of (data ?? []) as Array<{ owner: string; ends_on: string }>) {
    try {
      if (await remind(db, trial, now)) sent++;
    } catch {
      failed++;
    }
  }
  if (failed > 0) throw new Error(`${failed} trial reminder(s) couldn't be sent, so the next run tries again`);
  return sent;
}

/** Whether one was sent. False for someone who has paid, or whose trial is over. Throws when it should have gone and didn't. */
async function remind(db: SupabaseClient, trial: { owner: string; ends_on: string }, now: Date): Promise<boolean> {
  const { data: sub, error: subError } = await db.from("subscriptions").select("status, source").eq("owner", trial.owner).maybeSingle();
  if (subError) throw new Error(subError.message);
  if (sub?.status !== "active" || sub.source !== "trial") return false;
  const { data: user, error: userError } = await db.from("users").select("email").eq("id", trial.owner).maybeSingle();
  if (userError) throw new Error(userError.message);
  const email = (user as { email?: string | null } | null)?.email;
  if (!email) return false;

  // Marked before the email, so two runs can't both send it; unmarked if it doesn't go.
  const marked = await db.from("trials").update({ reminded_at: now.toISOString() }).eq("owner", trial.owner).is("reminded_at", null).select("owner");
  if (marked.error) throw new Error(marked.error.message);
  if ((marked.data ?? []).length === 0) return false;
  if (await sendEndingEmail(email, trial.ends_on)) {
    await recordNotice(db, { owner: trial.owner, kind: "billing", title: `Your free trial ends on ${planEndDate(trial.ends_on)}`, path: "/account" });
    return true;
  }
  await db.from("trials").update({ reminded_at: null }).eq("owner", trial.owner);
  throw new Error("not sent");
}

function sendEndingEmail(email: string, endsOn: string): Promise<boolean> {
  const site = process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";
  const day = planEndDate(endsOn);
  return sendPlainEmail(
    email,
    `Your free trial ends on ${day}`,
    `Hi,

Your free trial of the ${PLAN_LABELS[TRIAL.plan]} plan runs until the end of ${day}. It then stops by itself, with nothing to pay or cancel.

To keep your scans running, choose a plan before then: ${site}/pricing

If you don't, your scheduled scans and paid features stop. Your account and past reports are still there.

Questions? Get in touch: ${site}/contact

— Andrew & the Hebrides Cyber team`,
  );
}
