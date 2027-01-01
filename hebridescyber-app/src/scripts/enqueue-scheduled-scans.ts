// Used by .github/workflows/scheduled-scans.yml to enqueue one scan_jobs row
// per (active-subscription owner, monitored target) pair, replacing the old
// "build an HTTP matrix and curl run-scan per target" approach — see
// sql/migrations/008_scan_jobs.sql and src/scripts/run-queued-scan-jobs.ts.
//
// Only enqueues targets with a real, on-file domain verification
// (verifications.verified_at) — the old approach relied on run-scan's own
// step-2 gate to reject unverified targets at call time; this script now
// does that filtering itself, since the queued worker runs the scan
// directly rather than calling run-scan. See src/lib/ownership.ts's
// isDomainVerified for why this doesn't just re-check DNS live.
//
// With --windowed it looks only at sites that have a scan window. The nightly
// run happens at one time of day, so a site whose window is shut then would
// never be scanned; .github/workflows/scan-windows.yml runs this in between.
//
// Run locally with:
//   SUPABASE_URL=... SUPABASE_SERVICE_ROLE_KEY=... npx tsx src/scripts/enqueue-scheduled-scans.ts

import { siteMark } from "../lib/assetRegister/ownershipStore";
import { appendFileSync } from "node:fs";
import { isMissingSchemaError } from "../lib/dbErrors";
import { readAllRows } from "../lib/pagedRead";
import { lapseExpiredGrace } from "../lib/paymentGrace";
import { endFinishedPlans } from "../lib/planEnd";
import { filterConsole, forPublicLog } from "../lib/publicLog";
import { createScriptSupabase } from "../lib/scriptSupabase";
import { isDomainVerified } from "../lib/ownership";
import { sweepSignIns } from "../lib/signInChecks";
import { applySiteLimits, readRunningSites } from "../lib/siteLimits";
import { NIGHTLY_SLACK_MS, isScanDue, type Plan } from "../lib/scanCadence";
import { remindEndingTrials } from "../lib/trial";
import { isWithinScanWindow, windowMinutes, windowOpenedAt, windowSlackMs, type ScanWindow } from "../lib/scanWindows";
import { recentRecheckRuns, type RecheckRuns } from "../lib/threatWatch/recheckRuns";

type SubscriptionRow = { id: string; owner: string; plan: string };
type TargetRow = {
  id: string;
  owner: string;
  target_url: string;
  scan_window_start: string | null;
  scan_window_end: string | null;
  scan_window_tz: string | null;
};

async function main() {
  filterConsole();
  const windowedOnly = process.argv.includes("--windowed");
  const supabaseAdmin = createScriptSupabase();

  // First, so a plan whose grace period has run out gets no more scans. A
  // failure is a warning on the run, not a failed step, which would stop
  // everyone else's scans too. The next hourly run tries again.
  try {
    const lapsed = await lapseExpiredGrace(supabaseAdmin);
    if (lapsed > 0) console.log(`Ended ${lapsed} payment grace period(s).`);
  } catch (err) {
    console.error(`::warning::${(err as Error).message}`);
  }

  // The same for a trial, or a plan we gave someone with a last day, such as a beta place.
  try {
    const ended = await endFinishedPlans(supabaseAdmin);
    if (ended > 0) console.log(`Ended ${ended} given plan(s) past their last day.`);
  } catch (err) {
    console.error(`::warning::${(err as Error).message}`);
  }

  try {
    const reminded = await remindEndingTrials(supabaseAdmin);
    if (reminded > 0) console.log(`Told ${reminded} customer(s) their trial is about to end.`);
  } catch (err) {
    console.error(`::warning::${(err as Error).message}`);
  }

  // Here because this is the job that runs every hour and can send email.
  try {
    const { told, errors } = await sweepSignIns(supabaseAdmin, process.env.NEXT_PUBLIC_SITE_URL || undefined);
    if (told > 0) console.log(`Told ${told} customer(s) about a new sign-in.`);
    for (const e of errors) console.error(`::warning::${forPublicLog(e)}`);
  } catch (err) {
    console.error(`::warning::${(err as Error).message}`);
  }

  // Then sites a smaller plan no longer covers, so they aren't queued below.
  try {
    const { paused, resumed, errors } = await applySiteLimits(supabaseAdmin);
    if (paused + resumed > 0) console.log(`Paused ${paused} site(s) over their plan's limit, resumed ${resumed}.`);
    for (const e of errors) console.error(`::warning::${forPublicLog(e)}`);
  } catch (err) {
    console.error(`::warning::Site limits: ${(err as Error).message}`);
  }

  // Both lists are read in full or not at all: a list cut short at Supabase's
  // row cap would leave the rest of the sites unscanned with nothing to show it.
  const activeSubs = await readAllRows<SubscriptionRow>(() =>
    supabaseAdmin.from("subscriptions").select("id, owner, plan").eq("status", "active")
  );
  if (!activeSubs.ok) {
    console.error("Failed to fetch active subscriptions:", activeSubs.error.message);
    return process.exit(1);
  }

  const activeOwners = activeSubs.rows.map((s) => s.owner);
  if (activeOwners.length === 0) {
    console.log("No active subscriptions — nothing to enqueue.");
    return;
  }

  // owner -> plan, so the per-target interval check below knows which
  // cadence (see src/lib/scanCadence.ts) applies without a second lookup.
  const ownerPlans = new Map<string, Plan>(activeSubs.rows.map((s) => [s.owner, s.plan as Plan]));

  let targets: TargetRow[];
  try {
    targets = await readRunningSites<TargetRow>(supabaseAdmin, activeOwners, "id, owner, target_url, scan_window_start, scan_window_end, scan_window_tz");
  } catch (err) {
    console.error("Failed to fetch monitored targets:", (err as Error).message);
    return process.exit(1);
  }

  // Its own read, so a database without migration 147 still scans everything on
  // the plan's schedule. Any other failure stops the run: scanning a site more
  // often than its owner chose isn't a safe guess.
  const chosen = await readAllRows<{ id: string; scan_every_days: number }>(() =>
    supabaseAdmin.from("monitored_targets").select("id, scan_every_days").not("scan_every_days", "is", null)
  );
  if (!chosen.ok && !isMissingSchemaError(chosen.error)) {
    console.error("Failed to read how often sites are scanned:", chosen.error.message);
    return process.exit(1);
  }
  const everyDays = new Map(chosen.ok ? chosen.rows.map((r) => [r.id, r.scan_every_days]) : []);

  // A recheck (Threat Watch's or E-79's) is a narrowed look at one asset:
  // neither a queued one nor a finished one stands in for the site's own scan.
  const recheckRuns = new Map<string, RecheckRuns>();
  const rechecksOf = async (owner: string): Promise<RecheckRuns> => {
    const runs = recheckRuns.get(owner) ?? (await recentRecheckRuns(supabaseAdmin, owner));
    recheckRuns.set(owner, runs);
    return runs;
  };

  let enqueued = 0;
  let notQueued = 0;
  let skippedUnverified = 0;
  let skippedAlreadyQueued = 0;
  let skippedTooRecent = 0;
  let skippedOutsideWindow = 0;
  let skippedFailedTonight = 0;
  // Its earlier jobs or scans couldn't be read, so it may already have been
  // scanned. The next run looks again.
  let skippedUnreadable = 0;
  const unreadable = (targetId: string, what: string, error: { message: string }) => {
    skippedUnreadable++;
    console.error(`Failed to read earlier ${what} of monitored target ${targetId}:`, error.message);
  };

  for (const target of targets) {
    const window: ScanWindow = {
      startTime: target.scan_window_start ?? null,
      endTime: target.scan_window_end ?? null,
      timezone: target.scan_window_tz ?? "UTC",
    };
    if (windowedOnly && windowMinutes(window) === null) continue;

    if (!(await isDomainVerified(supabaseAdmin, target.owner, target.target_url))) {
      // isDomainVerified() answers false for a failed read too, which mustn't be counted as unverified.
      const { error } = await supabaseAdmin.from("verifications").select("id").eq("owner", target.owner).limit(1);
      if (error) {
        unreadable(target.id, "domain verification", error);
        continue;
      }
      if ((await siteMark(supabaseAdmin, target.owner, target.target_url)) === "error") {
        unreadable(target.id, "ownership mark", { message: "read failed" });
        continue;
      }
      skippedUnverified++;
      continue;
    }

    if (!isWithinScanWindow(window, new Date())) {
      skippedOutsideWindow++;
      continue;
    }

    const rechecks = await rechecksOf(target.owner);
    const { data: existing, error: existingError } = await supabaseAdmin
      .from("scan_jobs")
      .select("id")
      .eq("owner", target.owner)
      .eq("target_url", target.target_url)
      .in("status", ["pending", "running"])
      .limit(50);

    if (existingError) {
      unreadable(target.id, "jobs", existingError);
      continue;
    }
    if ((existing ?? []).some((j) => !rechecks.jobIds.has(j.id))) {
      skippedAlreadyQueued++;
      continue;
    }

    // One failed attempt per opening of the window. scan-windows.yml looks every
    // hour, so a scan that can't work would otherwise start again each time, and
    // an offensive one must never restart by itself.
    const openedAt = windowOpenedAt(window, new Date());
    if (openedAt) {
      const { data: failed, error: failedError } = await supabaseAdmin
        .from("scan_jobs")
        .select("id")
        .eq("owner", target.owner)
        .eq("target_url", target.target_url)
        .eq("status", "failed")
        .gte("created_at", openedAt.toISOString())
        .limit(50);
      if (failedError || (failed ?? []).some((j) => !rechecks.jobIds.has(j.id))) {
        if (failedError) console.error(`Failed to read earlier jobs of monitored target ${target.id}:`, failedError.message);
        skippedFailedTonight++;
        continue;
      }
    }

    // Plan-tier cadence gate (see src/lib/scanCadence.ts): skip targets that
    // were completed too recently for their owner's plan. No new column —
    // this just looks at the most recent completed `scans` row for this
    // (owner, target_url) pair.
    const plan = ownerPlans.get(target.owner);
    if (plan) {
      const { data: lastScans, error: lastScansError } = await supabaseAdmin
        .from("scans")
        .select("id, created_at")
        .eq("owner", target.owner)
        .eq("target_url", target.target_url)
        .eq("status", "completed")
        .order("created_at", { ascending: false })
        .limit(50);
      if (lastScansError) {
        unreadable(target.id, "scans", lastScansError);
        continue;
      }
      // Only for a site without a window, which just the nightly run looks at:
      // the hourly runs would scan an all-day window every 18 hours.
      const slackMs = windowMinutes(window) === null ? NIGHTLY_SLACK_MS : windowSlackMs(window);
      const lastScan = (lastScans ?? []).find((s) => !rechecks.scanIds.has(s.id));

      if (!isScanDue(plan, lastScan?.created_at ?? null, new Date(), slackMs, everyDays.get(target.id) ?? null)) {
        skippedTooRecent++;
        continue;
      }
    }

    const { error: insertError } = await supabaseAdmin
      .from("scan_jobs")
      .insert({ owner: target.owner, target_url: target.target_url });

    if (insertError) {
      // The id, not the address: Actions logs are public.
      console.error(`Failed to enqueue monitored target ${target.id}:`, insertError.message);
      notQueued++;
      continue;
    }
    enqueued++;
  }

  // scan-windows.yml starts the scan workers only when there is something to do.
  if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, `enqueued=${enqueued}\n`);
  console.log(
    `Enqueued ${enqueued} scan job(s). Skipped ${skippedUnverified} unverified, ` +
      `${skippedAlreadyQueued} already-queued, ${skippedTooRecent} not-yet-due, ${skippedOutsideWindow} outside-window, ${skippedFailedTonight} already-failed-this-window, ${skippedUnreadable} unreadable.`
  );
  // A warning, not a failed step, which would stop the scans that were queued.
  if (notQueued + skippedUnreadable > 0) console.error(`::warning::${notQueued + skippedUnreadable} site(s) could not be checked or queued. The next run tries again.`);
}

main().catch((err) => {
  console.error("enqueue-scheduled-scans failed:", err);
  process.exit(1);
});
