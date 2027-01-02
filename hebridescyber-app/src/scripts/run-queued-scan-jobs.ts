// The free-tier "worker": claims scan_jobs rows via the claim_scan_job()
// SKIP LOCKED RPC (sql/migrations/008_scan_jobs.sql) and runs each one to
// completion using the exact same executeScan() the dashboard's synchronous
// "Run scan" button uses (src/lib/scanExecution.ts) — just invoked directly
// in this ephemeral GitHub Actions runner instead of via the Azure Function.
//
// Multiple shards of this script can run concurrently (see
// .github/workflows/scheduled-scans.yml's matrix) — SKIP LOCKED guarantees
// no two shards ever claim the same job.
//
// Bounded on purpose: a fixed max job count and a wall-clock budget per run,
// so one Actions job can't run indefinitely. Whatever's left over gets
// picked up next time this workflow fires — matches the "fine at today's
// scale, revisit if it becomes a bottleneck" tone already used elsewhere in
// this codebase for its early-stage constraints.
//
// Run locally with:
//   SUPABASE_URL=... SUPABASE_SERVICE_ROLE_KEY=... npx tsx src/scripts/run-queued-scan-jobs.ts

import { isOffLimits } from "../lib/assetRegister/ownershipState";
import { siteMark } from "../lib/assetRegister/ownershipStore";
import { captureWorkerError, captureWorkerFatal, flushWorkerSentry, initWorkerSentry, logPrefix, type JobContext } from "../lib/workerSentry";
import { filterConsole, forPublicLog } from "../lib/publicLog";
import type { SupabaseClient } from "@supabase/supabase-js";
import { createScriptSupabase } from "../lib/scriptSupabase";
import { pathToFileURL } from "node:url";
import { validateNoSsrf, isDomainVerified } from "../lib/ownership";
import { onlyPublic, ourDatabase } from "../lib/publicNetwork";
import { executeScan } from "../lib/scanExecution";
import { leavingOut, loadLeftOut } from "../lib/leftOut";
import { executeVersionRecheck } from "../lib/versionRecheck";
import { executeFindingRecheck } from "../lib/findingRecheck";
import { fullRetestRefusal, toolsForRecheck } from "../lib/findingRetest";
import { loadRetestSite } from "../lib/retestSite";
import { isMissingSchemaError } from "../lib/dbErrors";
import { planGate, profileAllowedForPlan } from "../lib/planAccess";
import { logAuditEvent } from "../lib/audit";
import { activeToolsRefusal, auditActiveToolsRefusal, auditOffensiveGate, describeRefusal, evaluateOffensiveGate, isEngagementRefusal } from "../lib/offensiveGate";
import { limitedTestOn } from "../lib/limitedTest";
import { readAllRows } from "../lib/pagedRead";
import { scopeHostFromUrl } from "../lib/exploitability/scope/scopeGuard";
import { runActiveScan, runOffensiveScan } from "../lib/offensiveWatchdog";
import { enablesOffensiveTools, toolsSendTestInput, usesActiveTools } from "../lib/scanProfiles";
import type { ScanProfile, ExtendedToolName } from "../lib/scanProfiles";
import { findThreatRecheckForJob, rechecksPaused, settleThreatRecheckForJob } from "../lib/threatWatch/recheck";
import { recheckScanConfig as threatRecheckScanConfig } from "../lib/threatWatch/safeChecks";
import { recheckScanConfig } from "../lib/kevRecheck/plan";
import { findRecheckForJob, linkRecheckScan, settleRecheckForJob } from "../lib/kevRecheck/service";
import { saveForSure } from "../lib/saveForSure";
import { settleFailedJob } from "../lib/scanJobFailure";
import { sweepScanFailures } from "../lib/scanFailureEmail";
import type { FailureClass } from "../lib/scanFailure";
import { CANCEL_POLL_MS, cancelRequested, watchForCancel } from "../lib/scanCancel";
import { HaltController, runWithHalt, ToolHaltedError } from "../lib/toolHalt";
import { isWithinScanWindow } from "../lib/scanWindows";

const SITE_URL = process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";

// With a "full"/"api"/"cms"/"osint" scan profile, a single job can take up to ~3.5 minutes
// (sqlmap's own 180s timeout is the long pole, run in parallel with the
// other tools) versus ~10-30s for passive-only checks — both budgets sized
// accordingly, well inside a single Actions job's own ~6 hour limit.
const MAX_JOBS_PER_RUN = 15;
const TIME_BUDGET_MS = 25 * 60 * 1000; // 25 minutes
// While this worker's own retries wait, it asks the queue again this often, so
// a scan queued in the meantime isn't held up by the wait.
const RETRY_POLL_MS = 30_000;

type QueuedJob = { id: string; owner: string; target_url: string; scan_id: string | null; scan_profile: string | null; scan_created_by_worker?: boolean | null; retry_count?: number | null };

type Clock = { now: () => number; sleep: (ms: number) => Promise<void> };
const REAL_CLOCK: Clock = { now: Date.now, sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)) };

async function main() {
  const supabaseAdmin = createScriptSupabase();
  const workerId = process.env.WORKER_ID ?? `local-${process.pid}`;
  // Failures reach Sentry when SENTRY_DSN is set (a no-op otherwise).
  initWorkerSentry(workerId);
  await workQueue(supabaseAdmin, workerId);
  await flushWorkerSentry();
}

/** One worker run: recover, then claim and run jobs until the queue is empty or the budget is spent. Exported for tests. */
export async function workQueue(supabaseAdmin: SupabaseClient, workerId: string, clock: Clock = REAL_CLOCK): Promise<void> {
  const startedAt = clock.now();

  // Reset any scan_jobs rows stuck in 'running' past GitHub's job ceiling
  // (see 041_reset_stale_scan_jobs.sql for why it can't be shorter) — handles
  // runners killed mid-job (OOM, timeout, restart) so the job gets re-claimed
  // on this run rather than staying orphaned indefinitely.
  const { data: resetCount, error: resetError } = await supabaseAdmin.rpc("reset_stale_scan_jobs");
  if (resetError) {
    console.warn(`[${workerId}] reset_stale_scan_jobs: ${resetError.message}`);
  } else if ((resetCount as number) > 0) {
    console.log(`[${workerId}] reset ${resetCount} stale job(s) to pending — they will be re-claimed now.`);
  }
  // The recovery fails, rather than resets, a job that must not run again
  // (migration 108). Tell those owners, and any a dying worker missed.
  await sweepScanFailures(supabaseAdmin, SITE_URL);

  let processed = 0;
  let succeeded = 0;
  let failed = 0;
  let retried = 0;
  // The retries this run scheduled, and when each comes due. Nothing else would pick them
  // up before the next cron, so the worker waits for them within its budget.
  const retriesDue = new Map<string, number>();

  while (processed < MAX_JOBS_PER_RUN && clock.now() - startedAt < TIME_BUDGET_MS) {
    const { data: claimed, error: claimError } = await supabaseAdmin.rpc("claim_scan_job", {
      worker_id: workerId,
    });

    if (claimError) {
      console.error("claim_scan_job RPC failed:", claimError.message);
      captureWorkerFatal(new Error(`claim_scan_job RPC failed: ${claimError.message}`), workerId, "claim");
      break;
    }

    const job = claimed?.[0] as QueuedJob | undefined;
    if (!job) {
      // Not worth waiting for: one well past due (another worker has it), or one due after this run's budget.
      for (const [id, at] of retriesDue) if (at + RETRY_POLL_MS <= clock.now() || at >= startedAt + TIME_BUDGET_MS) retriesDue.delete(id);
      if (retriesDue.size === 0) break; // queue is empty
      await clock.sleep(RETRY_POLL_MS);
      continue;
    }

    processed++;
    retriesDue.delete(job.id);
    console.log(`[${workerId}] claimed ${logPrefix(job)}`);

    // One job throwing must not take the rest of the batch down with it (it used
    // to reject main(), which exited the whole worker and left every unclaimed
    // job for the next run): record it against the job and move on.
    let ok = false;
    let retryAt: number | null = null;
    const onRetry = (at: number) => {
      retryAt = at;
    };
    try {
      ok = await onlyPublic(() => runOne(supabaseAdmin, job, workerId, { now: clock.now, onRetry }), { allow: ourDatabase() });
    } catch (err) {
      await failJobRow(supabaseAdmin, job, workerId, err, { now: clock.now, onRetry, stage: "run" });
    }
    if (ok) succeeded++;
    else if (retryAt !== null) {
      retried++;
      retriesDue.set(job.id, retryAt);
    } else failed++;

    // Threat Watch "Check it's fixed": if this job was a recheck, evaluate the
    // new evidence now. Best-effort: the hourly run settles what this misses.
    try {
      const settled = job.scan_profile === "exposure" ? await settleThreatRecheckForJob(supabaseAdmin, job.id) : null;
      if (settled) console.log(`${logPrefix(job)} Threat Watch recheck settled: ${settled.outcome}`);
    } catch (err) {
      console.warn(`${logPrefix(job)} Threat Watch recheck could not be settled (the hourly run retries): ${forPublicLog((err as Error).message)}`);
    }

    // E-79: if this job was a KEV recheck, settle it now (re-match, then the
    // one alert per account per CVE) rather than at the next 6-hourly sweep.
    // Best-effort: a failure here is retried by that sweep.
    try {
      const settled = await settleRecheckForJob(supabaseAdmin, job.id, { now: new Date(), siteUrl: SITE_URL });
      if (settled) {
        console.log(
          `${logPrefix(job)} KEV recheck settled — ${settled.confirmed} still affected, ${settled.cleared} cleared, ${settled.unverified} unverified, ${settled.alertsSent} alert(s) sent`
        );
        for (const e of settled.errors) console.warn(`${logPrefix(job)} KEV recheck: ${forPublicLog(e)}`);
      }
    } catch (err) {
      console.warn(`${logPrefix(job)} KEV recheck could not be settled (the 6-hourly sweep retries): ${forPublicLog((err as Error).message)}`);
    }
  }

  console.log(`[${workerId}] done — processed ${processed}, succeeded ${succeeded}, failed ${failed}, to be retried ${retried}.`);
}

type RunOptions = { now?: () => number; onRetry?: (at: number) => void };

/** Queues the job again or fails it for good (settleFailedJob). Only a final, unexpected failure goes to Sentry. */
async function failJobRow(
  supabaseAdmin: SupabaseClient,
  job: QueuedJob,
  workerId: string,
  err: unknown,
  options: RunOptions & { stage: string; failure?: FailureClass; expected?: boolean }
): Promise<void> {
  const message = err instanceof Error ? err.message : String(err);
  const settled = await settleFailedJob(supabaseAdmin, job, message, {
    failure: options.failure,
    offensive: async () => {
      const config = await resolveScanConfig(supabaseAdmin, job);
      return enablesOffensiveTools(config.profile, config.toolOverrides);
    },
    siteUrl: SITE_URL,
    now: options.now ?? Date.now,
  });
  // The reason code only: the message can name the customer's site, and the
  // Actions logs are public. The full text is in scan_jobs.last_error.
  if (settled.retryAt !== null) {
    console.warn(`${logPrefix(job)} failed (${settled.code}); it will be tried again at ${new Date(settled.retryAt).toISOString()}`);
    options.onRetry?.(settled.retryAt);
    return;
  }
  console.error(`${logPrefix(job)} failed (${settled.code})`);
  if (!options.expected) captureWorkerError(err instanceof Error ? err : new Error(message), jobContext(job, workerId), options.stage);
}

type ScanConfig = { profile: ScanProfile; toolOverrides?: Partial<Record<ExtendedToolName, boolean>> };

/**
 * Pure decision logic for "which scan profile/tool-overrides does this job
 * get" — kept separate from resolveScanConfig()'s Supabase fetches so it's
 * unit-testable without a mocked client, the same way ticketLinks.ts's
 * decideTicketAction() is. Precedence:
 *   1. An explicit per-job override (job.scan_profile) wins outright.
 *   2. An on-demand job (job.scan_id preset) always stays "safe" —
 *      unchanged from today's passive-only on-demand behaviour. A scheduled
 *      job being tried again also has one, which the worker filled in the
 *      first time (scan_created_by_worker): it keeps its target's profile.
 *   3. A scheduled job's target's scan_bundle_id, if set, wins over its
 *      plain scan_profile column.
 *   4. Otherwise the target's plain scan_profile column, defaulting to
 *      "full" if there's no monitored_targets row at all (matches today's
 *      unconditional-extended-tools behaviour for a scheduled job with no
 *      target row, which shouldn't normally happen but is the safe default
 *      if it does).
 *   0. Before all of these: a job that runs an E-79 recheck
 *      (exposure_rechecks, src/lib/kevRecheck/) always gets the narrowed,
 *      non-intrusive recheck config — version and banner reads only.
 */
export function decideScanConfig(
  job: { scan_id: string | null; scan_profile: string | null; scan_created_by_worker?: boolean | null },
  target: { scan_profile: string; scan_bundle_id: string | null } | null,
  bundle: { base_profile: string; tool_overrides: Record<string, boolean> } | null,
  recheck: { id: string; reason: string } | null = null
): ScanConfig {
  if (recheck) return recheckScanConfig();
  if (job.scan_profile) return { profile: job.scan_profile as ScanProfile };
  if (isOnDemand(job)) return { profile: "safe" };
  if (target?.scan_bundle_id && bundle) {
    return { profile: bundle.base_profile as ScanProfile, toolOverrides: bundle.tool_overrides };
  }
  return { profile: (target?.scan_profile as ScanProfile) ?? "full" };
}

function isOnDemand(job: { scan_id: string | null; scan_created_by_worker?: boolean | null }): boolean {
  return Boolean(job.scan_id) && !job.scan_created_by_worker;
}

async function resolveScanConfig(supabaseAdmin: SupabaseClient, job: QueuedJob): Promise<ScanConfig> {
  // Explicit override / on-demand cases never need a target lookup at all.
  if (job.scan_profile || isOnDemand(job)) return decideScanConfig(job, null, null);

  // A failed read throws, and so is tried again: it must not pass for "no
  // target row", which would run the full profile on a target set to less.
  const { data: target, error: targetError } = await supabaseAdmin
    .from("monitored_targets")
    .select("scan_profile, scan_bundle_id")
    .eq("owner", job.owner)
    .eq("target_url", job.target_url)
    .maybeSingle();
  if (targetError) throw new Error(`Could not read the target's scan profile: ${targetError.message}`);

  if (!target?.scan_bundle_id) return decideScanConfig(job, target ?? null, null);

  const { data: bundle, error: bundleError } = await supabaseAdmin
    .from("scan_bundles")
    .select("base_profile, tool_overrides")
    .eq("id", target.scan_bundle_id)
    .maybeSingle();
  if (bundleError) throw new Error(`Could not read the target's scan bundle: ${bundleError.message}`);

  return decideScanConfig(job, target, bundle ?? null);
}

function jobContext(job: { id: string; scan_id: string | null; target_url: string }, workerId: string): JobContext {
  return { workerId, jobId: job.id, scanId: job.scan_id, targetUrl: job.target_url };
}

const STOPPED: FailureClass = { temporary: false, code: "stopped" };
const wasStopped = (error: string) => error.startsWith("Testing was stopped part-way");

/**
 * Runs a scan or a recheck so that it can be stopped part-way: by its customer
 * cancelling it, or by a halt inside `run`. A halt that throws, as one before
 * anything started does, comes back as an error like any other.
 */
async function stoppable<T>(supabaseAdmin: SupabaseClient, jobId: string, run: () => Promise<T>): Promise<{ outcome: T | { ok: false; error: string }; cancelled: boolean }> {
  const controller = new HaltController();
  const watch = watchForCancel(supabaseAdmin, jobId, controller, CANCEL_POLL_MS);
  let outcome: T | { ok: false; error: string };
  try {
    outcome = await runWithHalt(controller, run);
  } catch (err) {
    if (!(err instanceof ToolHaltedError)) throw err;
    outcome = { ok: false, error: err.message };
  } finally {
    watch.stop();
    await controller.settled();
  }
  return { outcome, cancelled: controller.halted };
}

type FailJob = (message: string, unexpected?: boolean, failure?: FailureClass) => Promise<void>;

/** The finding a "Check it's fixed" job is about, or null for any other job. Throws when that can't be read, so it never runs as a scan of the site. */
async function findingToRecheck(supabaseAdmin: SupabaseClient, job: QueuedJob): Promise<string[] | null> {
  if (job.scan_profile || !isOnDemand(job)) return null;
  const { data, error } = await supabaseAdmin.from("scan_jobs").select("retest_check_ids").eq("id", job.id).maybeSingle();
  if (error && !isMissingSchemaError(error)) throw new Error(`Could not read what this job checks: ${error.message}`);
  const ids = (data as { retest_check_ids?: string[] | null } | null)?.retest_check_ids;
  return ids?.length ? ids : null;
}

/**
 * Runs one finding's recheck. The route made every one of these checks when it
 * queued the job; they are made again because the plan, the site's profile and
 * its scan window may have changed since. Ownership was re-checked in runOne().
 */
async function runFindingRecheck(supabaseAdmin: SupabaseClient, job: QueuedJob, scanId: string, checkIds: string[], now: Date, failJob: FailJob): Promise<boolean> {
  const refuse = async (message: string) => {
    await failJob(message, false, { temporary: false, code: "not_allowed" });
    return false;
  };
  const gate = await planGate(supabaseAdmin, job.owner, "basic");
  const [sub, user, loaded] = await Promise.all([
    supabaseAdmin.from("subscriptions").select("plan, status").eq("owner", job.owner).maybeSingle(),
    supabaseAdmin.from("users").select("is_admin").eq("id", job.owner).maybeSingle(),
    loadRetestSite(supabaseAdmin, job.owner, job.target_url),
  ]);
  if (gate === "error" || sub.error || user.error || !loaded.ok) {
    await failJob("Could not read the plan or the site's settings.", true, { temporary: true, code: "temporary" });
    return false;
  }
  if (gate === "denied") return refuse("Deep checks need an active plan.");
  const { target, bundle } = loaded.site;
  const refusal = fullRetestRefusal(checkIds[0], target, bundle, now);
  if (refusal) return refuse(refusal);

  const chosen = (bundle?.base_profile ?? target?.scan_profile ?? "full") as ScanProfile;
  const profile = profileAllowedForPlan(chosen, sub.data, Boolean((user.data as { is_admin?: boolean } | null)?.is_admin));
  const tools = toolsForRecheck(checkIds, profile, profile === chosen ? bundle?.tool_overrides : undefined);
  if (tools.length === 0) return refuse("This plan doesn't include the check that found this.");
  const active = toolsSendTestInput(tools, profile);
  const held = active ? await activeToolsRefusal(supabaseAdmin, job.owner, job.target_url) : null;
  if (held) {
    await auditActiveToolsRefusal(supabaseAdmin, job, held, profile);
    await failJob(`Not tested: ${describeRefusal(held)}.`, false, STOPPED);
    return false;
  }

  await supabaseAdmin.from("scans").update({ status: "running" }).eq("id", scanId);
  const recheck = () => executeFindingRecheck(supabaseAdmin, job, scanId, { checkIds, tools, profile });
  const { outcome: result } = await stoppable(supabaseAdmin, job.id, () => (active ? runActiveScan(supabaseAdmin, job, scanId, recheck) : recheck()));
  if (!result.ok) {
    if (wasStopped(result.error)) await failJob(result.error, false, STOPPED);
    else if ("temporary" in result) await failJob(result.error, false, { temporary: true, code: "temporary" });
    else await failJob(result.error, true);
    return false;
  }
  await finishJob(supabaseAdmin, job.id);
  console.log(`${logPrefix({ id: job.id, scan_id: scanId })} completed (one finding rechecked)`);
  return true;
}

/** How long a run waits before it looks again for one it can't run beside. */
const ANOTHER_RUN_WAIT_MS = 5 * 60_000;

/** Whether an earlier-claimed job of this account is on a system in the same test, when that test has a speed limit. */
async function mustWaitForAnotherRun(supabaseAdmin: SupabaseClient, job: QueuedJob, now: Date): Promise<boolean | "error"> {
  const read = await limitedTestOn(supabaseAdmin, job.owner, scopeHostFromUrl(job.target_url) ?? "", now);
  const test = read.ok ? read.test : null;
  if (read.ok && !test) return false;
  const jobs = await readAllRows<{ id: string; target_url: string; claimed_at: string | null }>(() => supabaseAdmin.from("scan_jobs").select("id, target_url, claimed_at").eq("owner", job.owner).eq("status", "running"));
  if (!jobs.ok) return "error";
  const running = jobs.rows;
  // The limit can't be read. Alone, there is nothing to run beside, and a run that
  // sends test input is stopped by its own check of the limit (offensiveWatchdog.ts).
  if (!test) return running.some((r) => r.id !== job.id) ? "error" : false;
  const place = (r: { id: string; claimed_at: string | null }) => [Date.parse(r.claimed_at ?? "") || 0, r.id] as const;
  const mine = running.find((r) => r.id === job.id);
  if (!mine) return "error";
  const [myTime, myId] = place(mine);
  return running.some((r) => {
    const [time, id] = place(r);
    return r.id !== job.id && test.hosts.includes(scopeHostFromUrl(r.target_url) ?? "") && (time < myTime || (time === myTime && id < myId));
  });
}

/** Exported for tests. */
export async function runOne(
  supabaseAdmin: SupabaseClient,
  job: QueuedJob,
  workerId: string = "local",
  options: RunOptions = {}
): Promise<boolean> {
  // Read before anything contacts the site. Not knowing what to keep away from means not starting.
  const list = await loadLeftOut(supabaseAdmin, job.owner, job.target_url);
  if (!list.ok) {
    await failJobRow(supabaseAdmin, job, workerId, `Could not read which pages never to visit: ${list.error}`, { ...options, stage: "job", failure: { temporary: true, code: "temporary" } });
    return false;
  }
  return leavingOut(list.leftOut, () => runJob(supabaseAdmin, job, workerId, options));
}

async function runJob(supabaseAdmin: SupabaseClient, job: QueuedJob, workerId: string, options: RunOptions): Promise<boolean> {
  // Declared before failJob (which reads it for log prefixes and correlation).
  let scanId = job.scan_id;

  /**
   * `unexpected` marks a failure that is a bug or an outage (the scan engine
   * erroring, a row that could not be created) as opposed to a normal outcome
   * (the domain is no longer verified): only the former goes to Sentry.
   * `failure` is passed where this worker itself refused the job.
   */
  async function failJob(message: string, unexpected = false, failure?: FailureClass) {
    await failJobRow(supabaseAdmin, job, workerId, message, { ...options, stage: "job", failure, expected: !unexpected });
  }

  // Re-checked here even though enqueue-scheduled-scans.ts (and
  // src/pages/api/run-scan.ts, for on-demand jobs) already filtered on this —
  // a job can sit in the queue for a while, and defense in depth costs
  // nothing. Same reasoning as run-scan.ts's own SSRF re-check at execution
  // time, not just at scan-creation time.
  try {
    await validateNoSsrf(job.target_url);
  } catch (err) {
    await failJob(`SSRF check failed: ${(err as Error).message}`);
    return false;
  }

  if (!(await isDomainVerified(supabaseAdmin, job.owner, job.target_url))) {
    // isDomainVerified() answers false for a failed read too. Ask again, so an
    // outage is tried again rather than reported as an unverified domain.
    const { error } = await supabaseAdmin.from("verifications").select("id").eq("owner", job.owner).limit(1);
    const mark = error ? null : await siteMark(supabaseAdmin, job.owner, job.target_url);
    if (error) await failJob(`Could not read domain verifications: ${error.message}`, true);
    else if (mark === "error") await failJob("Could not read whether this site may be tested.", true);
    else if (isOffLimits(mark)) await failJob("The customer marked this site as not to be tested.", false, { temporary: false, code: "off_limits" });
    else await failJob("Domain ownership verification is no longer on file for this target.", false, { temporary: false, code: "ownership" });
    return false;
  }

  // job.scan_id distinguishes the two sources this queue now serves:
  //   - null: a scheduled job (enqueue-scheduled-scans.ts) — this worker owns
  //     the whole scans row lifecycle and resolves its scan profile from the
  //     target (or an explicit job-level override), since every scheduled
  //     target already has a verified, paying-subscription owner behind it.
  //   - set: an on-demand job (src/pages/api/run-scan.ts) — the scans row
  //     already exists (created when the customer clicked "Run scan"), so
  //     this worker reuses it and stays on the "safe" profile, matching what
  //     /what-we-check tells customers an on-demand scan does.
  // Idempotency guard: a second job for a scan that has already completed
  // (an older double-enqueue, or a stale-job reset racing a run that did
  // finish) must not run it again — that's how one scan ended up with two
  // scan_results rows. An admin retry is unaffected: it sets the scan back
  // to "queued" before re-enqueuing.
  if (scanId) {
    const { data: existing, error: existingError } = await supabaseAdmin.from("scans").select("status").eq("id", scanId).maybeSingle();
    if (existingError) {
      // Trying again is safe: settleFailedJob never moves a finished scan back to "queued".
      await failJob(`Could not read the scan's status: ${existingError.message}`, true, { temporary: true, code: "temporary" });
      return false;
    }
    if (existing?.status === "completed" || existing?.status === "rechecked") {
      await finishJob(supabaseAdmin, job.id);
      console.log(`${logPrefix({ id: job.id, scan_id: scanId })} skipped — already completed`);
      return true;
    }
  }

  // In a test with a speed limit, two runs at once would each keep to it and
  // together go over. The one claimed first carries on; this one waits its turn.
  const wait = await mustWaitForAnotherRun(supabaseAdmin, job, new Date((options.now ?? Date.now)()));
  if (wait === "error") {
    await failJob("Could not read whether another scan is testing the same systems.", true, { temporary: true, code: "temporary" });
    return false;
  }
  if (wait) {
    const at = (options.now ?? Date.now)() + ANOTHER_RUN_WAIT_MS;
    await saveForSure("the job's place in the queue", () => supabaseAdmin.from("scan_jobs").update({ status: "pending", run_after: new Date(at).toISOString(), claimed_at: null, claimed_by: null }).eq("id", job.id));
    console.log(`${logPrefix(job)} put back: another scan is testing the same systems, one at a time`);
    options.onRetry?.(at);
    return false;
  }

  let recheckIds: string[] | null;
  try {
    recheckIds = await findingToRecheck(supabaseAdmin, job);
  } catch (err) {
    await failJob((err as Error).message, true, { temporary: true, code: "temporary" });
    return false;
  }
  if (recheckIds && scanId) return runFindingRecheck(supabaseAdmin, job, scanId, recheckIds, new Date((options.now ?? Date.now)()), failJob);

  const cancelled: FailureClass = { temporary: false, code: "cancelled" };
  // Cancelled while it ran, then put back in the queue by a retry or the stale-job recovery.
  if (await cancelRequested(supabaseAdmin, job.id)) {
    await failJob("Cancelled by the customer.", false, cancelled);
    return false;
  }

  // A Threat Watch recheck runs only its allowlisted checks, whatever the
  // target's own profile says (safeChecks.ts, docs/THREAT-WATCH.md §5.4). Its
  // job always carries the exposure profile, so no other job needs the lookup.
  const threatRecheck = job.scan_profile === "exposure" ? await findThreatRecheckForJob(supabaseAdmin, job.id) : null;
  if (threatRecheck && (await rechecksPaused(supabaseAdmin))) {
    await failJob("Rechecks are switched off.", false, { temporary: false, code: "not_allowed" });
    return false;
  }
  // An E-79 recheck job runs only the recheck config (decideScanConfig step 0);
  // its one alert comes from settleRecheckForJob.
  const kevRecheck = job.scan_profile === "exposure" && !threatRecheck ? await findRecheckForJob(supabaseAdmin, job.id) : null;

  // A scheduled scan waits in the queue, or for a retry, so its site's window
  // may have shut since. "Scan now" and rechecks were asked for by a person.
  if (!threatRecheck && !kevRecheck && (!job.scan_id || job.scan_created_by_worker)) {
    const { data: sites, error } = await supabaseAdmin
      .from("monitored_targets")
      .select("scan_window_start, scan_window_end, scan_window_tz")
      .eq("owner", job.owner)
      .eq("target_url", job.target_url)
      .limit(1);
    if (error) {
      await failJob(`Could not read the site's scan window: ${error.message}`, true);
      return false;
    }
    const site = sites?.[0] as { scan_window_start: string | null; scan_window_end: string | null; scan_window_tz: string | null } | undefined;
    const window = { startTime: site?.scan_window_start ?? null, endTime: site?.scan_window_end ?? null, timezone: site?.scan_window_tz ?? "UTC" };
    if (!isWithinScanWindow(window, new Date((options.now ?? Date.now)()))) {
      if (job.scan_id) {
        await failJob("The site's scan window closed before the scan could be tried again.", false, { temporary: false, code: "temporary" });
        return false;
      }
      // Never started, so nothing failed: the site is still due, and is queued again when the window opens.
      await finishJob(supabaseAdmin, job.id, { last_error: "Not started: the site's scan window had closed." });
      console.log(`${logPrefix(job)} not started: outside the site's scan window`);
      return true;
    }
  }

  let scanConfig: ScanConfig = threatRecheck
    ? threatRecheckScanConfig(threatRecheck.checks)
    : kevRecheck
      ? decideScanConfig(job, null, null, kevRecheck)
      : await resolveScanConfig(supabaseAdmin, job);

  // Authoritative gate for any configuration that would run the offensive-only
  // tools (brute-force / real attack). The UI and the DB CHECK constraint let
  // the value be stored, but nothing until here decides whether it may actually
  // RUN. evaluateOffensiveGate (src/lib/offensiveGate.ts) decides: the owner on
  // Tier A AND a current per-target authorization (offensive_scan_authorizations)
  // signed for an engagement, with the target inside the engagement's signed
  // scope, window, testing windows and expiry, and the engagement allowing the
  // offensive profile. The domain-ownership check above already ran.
  // When it is an engagement that says no (stopped, or this host or time is
  // outside it) the job ends as stopped: a scan the customer had set up as a test
  // of a system they've told us to leave alone must not quietly become another.
  // Anything else missing lowers it to a passive "safe" scan. Either way we
  // record why. This is the only place the offensive suite is unlocked; a comment
  // used to be the sole "gate".
  //
  // The condition asks enablesOffensiveTools() rather than comparing the
  // profile to "offensive": that comparison missed `ai-pentest`, which enables
  // the same four tools, and would miss a scan bundle whose tool_overrides turn
  // one on over a tame base profile.
  let offensiveRun: { engagementId: string | null } | null = null;
  if (enablesOffensiveTools(scanConfig.profile, scanConfig.toolOverrides)) {
    // Recorded before anything runs, and even if the gate then refuses: this
    // job is never put back in the queue automatically, by this worker or by
    // reset_stale_scan_jobs(). If it can't be recorded, nothing runs.
    const { error: markError } = await supabaseAdmin.from("scan_jobs").update({ no_auto_retry: true }).eq("id", job.id);
    if (markError) {
      await failJob(`Could not mark the job as never retried: ${markError.message}`, true);
      return false;
    }
    const requestedProfile = scanConfig.profile;
    const decision = await evaluateOffensiveGate(supabaseAdmin, job.owner, job.target_url);
    await auditOffensiveGate(supabaseAdmin, job, decision, requestedProfile);
    if (!decision.allowed && isEngagementRefusal(decision)) {
      console.warn(`${logPrefix({ id: job.id, scan_id: scanId ?? job.scan_id })} not run: ${forPublicLog(describeRefusal(decision))}`);
      await failJob(`Not tested: ${describeRefusal(decision)}.`, false, STOPPED);
      return false;
    }
    if (!decision.allowed) {
      console.warn(`${logPrefix({ id: job.id, scan_id: scanId ?? job.scan_id })} offensive tools refused for profile "${requestedProfile}" (${forPublicLog(describeRefusal(decision))}); downgrading to safe`);
      // Drops toolOverrides along with the profile — a "safe" profile carrying
      // an override that re-enabled an offensive tool would defeat the point.
      scanConfig = { profile: "safe" };
    } else {
      offensiveRun = { engagementId: decision.engagementId };
    }
  }

  // Lookout plans run at most the `exposure` profile, whatever is stored on
  // the target or the job (profileAllowedForPlan). If the plan can't be read,
  // fall back to `safe`, which runs no extended tools at all.
  {
    const [subRes, userRes] = await Promise.all([
      supabaseAdmin.from("subscriptions").select("plan, status").eq("owner", job.owner).maybeSingle(),
      supabaseAdmin.from("users").select("is_admin").eq("id", job.owner).maybeSingle(),
    ]);
    const requestedProfile = scanConfig.profile;
    if (subRes.error || userRes.error) {
      console.warn(`${logPrefix({ id: job.id, scan_id: scanId ?? job.scan_id })} plan could not be read; running "safe" instead of "${requestedProfile}"`);
      scanConfig = { profile: "safe" };
    } else {
      const allowed = profileAllowedForPlan(requestedProfile, subRes.data, Boolean((userRes.data as { is_admin?: boolean } | null)?.is_admin));
      if (allowed !== requestedProfile) {
        console.warn(`${logPrefix({ id: job.id, scan_id: scanId ?? job.scan_id })} Lookout plan: profile "${requestedProfile}" lowered to "${allowed}"`);
        await logAuditEvent(supabaseAdmin, {
          actorId: job.owner,
          ownerId: job.owner,
          action: "lookout_scan.profile_lowered",
          resourceType: "scan_job",
          resourceId: job.id,
          metadata: { target_url: job.target_url, requested: requestedProfile, ran: allowed },
        });
        // Drops toolOverrides with the profile, as the offensive gate does.
        scanConfig = { profile: allowed };
      }
    }
  }

  // Tools outside the offensive suite send test input too, and an ordinary scan
  // needs no authorisation for them. It still may not use them on a host the
  // customer left out of an open engagement or stopped one on, or when that can't
  // be read. Asked about what will really run, after the plan has had its say.
  // `safe` and not the same profile in passive modes, which could close findings
  // only the active one can see.
  let activeRun = false;
  if (!offensiveRun && usesActiveTools(scanConfig.profile, scanConfig.toolOverrides)) {
    const refusal = await activeToolsRefusal(supabaseAdmin, job.owner, job.target_url);
    if (refusal) {
      console.warn(`${logPrefix({ id: job.id, scan_id: scanId ?? job.scan_id })} active tools refused for profile "${scanConfig.profile}" (${forPublicLog(describeRefusal(refusal))}); running safe`);
      await auditActiveToolsRefusal(supabaseAdmin, job, refusal, scanConfig.profile);
      scanConfig = { profile: "safe" };
    } else {
      activeRun = true;
    }
  }

  if (!scanId) {
    const { data: scan, error: insertError } = await supabaseAdmin
      .from("scans")
      .insert({
        owner: job.owner,
        target_url: job.target_url,
        status: "running",
        owner_verified: true,
      })
      .select("id")
      .single();

    if (insertError || !scan) {
      await failJob(insertError?.message ?? "Failed to create scans row", true);
      return false;
    }

    scanId = scan.id;
    // The mark first, on its own: without it a second try would run as on-demand.
    try {
      await saveForSure("the scan's origin", () => supabaseAdmin.from("scan_jobs").update({ scan_created_by_worker: true }).eq("id", job.id));
      await saveForSure("the scan's link to its job", () => supabaseAdmin.from("scan_jobs").update({ scan_id: scanId }).eq("id", job.id));
    } catch (err) {
      // Unlinked, this row would show as running for ever while a second try made another.
      await supabaseAdmin.from("scans").delete().eq("id", scanId);
      await failJob((err as Error).message, true);
      return false;
    }
  }

  if (!scanId) {
    // Unreachable — either job.scan_id was already set, or the insert above
    // succeeded (guarded by the insertError/!scan check). Kept as an explicit
    // guard rather than a non-null assertion so a future change to that logic
    // fails loudly here instead of passing a bad id to executeScan.
    await failJob("Internal error: scanId was not resolved before running the scan.", true);
    return false;
  }

  if (kevRecheck) {
    try {
      await linkRecheckScan(supabaseAdmin, kevRecheck.id, scanId);
    } catch (err) {
      await failJob((err as Error).message, true);
      return false;
    }
  }

  // Transition the scan to "running" now that a worker has actually claimed
  // it — run-scan.ts only sets "queued" at enqueue time, since a queued scan
  // may sit for hours if the on-demand dispatch fails and the daily cron is
  // the fallback. The "running" status should mean "a worker is actively
  // scanning right now", not "a scan_jobs row exists somewhere".
  await supabaseAdmin.from("scans").update({ status: "running" }).eq("id", scanId);

  // A recheck only reads versions. It is never run as a scan of the site: that
  // would send far more than the customer was told, and update its findings,
  // score and alerts from a look at one thing (versionRecheck.ts).
  if (threatRecheck || kevRecheck) {
    const recheck = await executeVersionRecheck(supabaseAdmin, scanId, job.owner, job.target_url, scanConfig);
    if (!recheck.ok) {
      await failJob(recheck.error, true);
      return false;
    }
    await finishJob(supabaseAdmin, job.id);
    console.log(`${logPrefix({ id: job.id, scan_id: scanId })} completed (recheck: versions only)`);
    return true;
  }

  const runScan = () =>
    executeScan(supabaseAdmin, scanId, job.owner, job.target_url, {
      profile: scanConfig.profile,
      toolOverrides: scanConfig.toolOverrides,
      leaveFailureToCaller: true,
      skipAi: (job.retry_count ?? 0) > 0,
    });
  // An offensive run carries on only while the gate keeps passing: the
  // watchdog asks it again every WATCHDOG_INTERVAL_MS and, the moment it
  // refuses (engagement stopped, authorisation revoked, window or testing
  // window closed, expiry passed, plan lapsed), kills the scan's tool
  // processes and starts no more. executeScan then fails the scan rather than
  // storing partial results. An ordinary scan with active tools is watched for a
  // stopped engagement in the same way.
  // The customer cancelling it stops any scan the same way.
  const { outcome, cancelled: haltedByCancel } = await stoppable(supabaseAdmin, job.id, () => {
    if (offensiveRun) return runOffensiveScan(supabaseAdmin, job, scanId, offensiveRun.engagementId, runScan);
    return activeRun ? runActiveScan(supabaseAdmin, job, scanId, runScan) : runScan();
  });
  if (!outcome.ok && (haltedByCancel || (await cancelRequested(supabaseAdmin, job.id)))) {
    await failJob(outcome.error, false, cancelled);
    return false;
  }
  if (!outcome.ok && (offensiveRun || activeRun) && wasStopped(outcome.error)) {
    await failJob(outcome.error, false, STOPPED);
    return false;
  }
  if (!outcome.ok) {
    await failJob(outcome.error, true);
    return false;
  }

  await finishJob(supabaseAdmin, job.id);
  console.log(`${logPrefix({ id: job.id, scan_id: scanId })} completed — score ${outcome.score}`);
  return true;
}

/** The scan itself is already saved, so a job that can't be marked done is reported, not failed. */
async function finishJob(supabase: SupabaseClient, jobId: string, more: Record<string, unknown> = {}): Promise<void> {
  try {
    await saveForSure("that the job finished", () => supabase.from("scan_jobs").update({ ...more, status: "completed" }).eq("id", jobId));
  } catch (err) {
    console.error(`[job ${jobId}]`, (err as Error).message);
  }
}

// Guarded so importing decideScanConfig() from a test doesn't also trigger
// a real run of main() (which would exit the process if SUPABASE_URL isn't
// set) — this is the first script in src/scripts/ that's imported rather
// than only ever executed directly via `tsx`, so no prior file needed this.
// pathToFileURL (not a raw `file://${process.argv[1]}` string) matters on
// Windows, where a naive concatenation gets the drive-letter path format
// and separators wrong.
if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  // Before anything runs: a scan prints from many modules, and the Actions logs are public.
  filterConsole();
  main().catch(async (err) => {
    console.error("run-queued-scan-jobs failed:", err);
    captureWorkerFatal(err, process.env.WORKER_ID ?? `local-${process.pid}`, "main");
    await flushWorkerSentry();
    process.exit(1);
  });
}
