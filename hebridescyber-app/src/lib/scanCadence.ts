import { perPlan } from "./entitlements";
import type { SubscriptionPlan } from "./planAccess";

// Plan-tier scan cadence: how long to wait since a target's last *completed*
// scan (see sql/migrations/001_init.sql's `scans.status`/`created_at`)
// before it's due to be scanned again by the scheduled queue
// (src/scripts/enqueue-scheduled-scans.ts). Keyed off `subscriptions.plan`
// — no new column/migration needed, this is computed against existing
// `scans` rows at enqueue time.
//
// Policy:
//   - Basic  = weekly (7 days) — matches the "Weekly automated scans"
//     pricing copy on /pricing, which was previously just aspirational
//     since the old enqueue script scanned every active subscription daily
//     regardless of plan.
//   - Pro    = daily (1 day)  — the existing cron already runs once a day
//     (`0 3 * * *` in .github/workflows/scheduled-scans.yml), so daily is
//     the fastest cadence available without standing up a second cron or
//     more infrastructure. Giving Pro a real frequency bump over Basic is
//     what actually justifies its price step; before this, Pro's pricing
//     copy didn't even mention frequency.
//   - Agency = daily (1 day)  — same cadence as Pro. Agency's differentiator
//     is multi-site monitoring and white-label reports, not scan speed, so
//     there's no need to invent a faster-than-daily tier that the current
//     once-a-day cron can't deliver anyway.
//   - Lookout Essentials / Assured = daily (1 day) — the managed exposure
//     review's "Pricing & Tiers" table (docs/DEFENSIVE-ASSESSMENT-PLAN.md)
//     promises daily automated checks on both.
export type Plan = SubscriptionPlan;

export const SCAN_INTERVAL_DAYS: Record<Plan, number> = perPlan("scanIntervalDays");

/** What a customer can choose for one site (migration 147), beside their plan's own. Not longer: after 14 days without a scan Pulse calls a site not checked. */
export const SITE_INTERVAL_CHOICES = [3, 7] as const;

/** A site can be scanned less often than its plan allows, never more. */
export const scanIntervalDays = (plan: Plan, chosen: number | null | undefined): number => Math.max(SCAN_INTERVAL_DAYS[plan], chosen ?? 0);

/**
 * The nightly run starts at a different time each day (GitHub delays it by
 * hours), so a full day between scans would skip a daily site whenever a run
 * started earlier than the last. What stops a second scan is the 18 hours still
 * required: our own clock (03:00) and GitHub's (about 10:00) can both start a run.
 */
export const NIGHTLY_SLACK_MS = 6 * 60 * 60 * 1000;

const DAY_MS = 24 * 60 * 60 * 1000;

/**
 * True when a target on `plan` is due for another scheduled scan, given the
 * `created_at` timestamp of its most recent *completed* scan (`null` if it
 * has never completed one — always due in that case).
 *
 * Pure/sync on purpose: enqueue-scheduled-scans.ts does the Supabase query
 * for `lastCompletedScanAt` and just passes the result in, so this function
 * (and the interval policy above) can be unit-tested without touching
 * Supabase at all. `slackMs` brings it forward for a site with a scan window
 * (scanWindows.ts's windowSlackMs), or for the nightly run. `chosenDays` is the
 * customer's own choice for the site.
 */
export function isScanDue(plan: Plan, lastCompletedScanAt: string | null, now: Date, slackMs = 0, chosenDays: number | null = null): boolean {
  if (!lastCompletedScanAt) return true;
  const elapsedMs = now.getTime() - new Date(lastCompletedScanAt).getTime();
  return elapsedMs >= scanIntervalDays(plan, chosenDays) * DAY_MS - slackMs;
}
