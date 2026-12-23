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

import { captureWorkerError, captureWorkerFatal, flushWorkerSentry, initWorkerSentry, logPrefix, type JobContext } from "../lib/workerSentry";
import type { SupabaseClient } from "@supabase/supabase-js";
import { createScriptSupabase } from "../lib/scriptSupabase";
import { pathToFileURL } from "node:url";
import { validateNoSsrf, isDomainVerified } from "../lib/ownership";
import { executeScan } from "../lib/scanExecution";
import { executeVersionRecheck } from "../lib/versionRecheck";
import { profileAllowedForPlan } from "../lib/planAccess";
import { logAuditEvent } from "../lib/audit";
import { auditOffensiveGate, describeRefusal, evaluateOffensiveGate } from "../lib/offensiveGate";
import { runOffensiveScan } from "../lib/offensiveWatchdog";
import { enablesOffensiveTools } from "../lib/scanProfiles";
import type { ScanProfile, ExtendedToolName } from "../lib/scanProfiles";
import { findThreatRecheckForJob, rechecksPaused, settleThreatRecheckForJob } from "../lib/threatWatch/recheck";
import { recheckScanConfig as threatRecheckScanConfig } from "../lib/threatWatch/safeChecks";
import { recheckScanConfig } from "../lib/kevRecheck/plan";
import { findRecheckForJob, linkRecheckScan, settleRecheckForJob } from "../lib/kevRecheck/service";

const SITE_URL = process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";

// With a "full"/"api"/"cms"/"osint" scan profile, a single job can take up to ~3.5 minutes
// (sqlmap's own 180s timeout is the long pole, run in parallel with the
// other tools) versus ~10-30s for passive-only checks — both budgets sized
// accordingly, well inside a single Actions job's own ~6 hour limit.
const MAX_JOBS_PER_RUN = 15;
const TIME_BUDGET_MS = 25 * 60 * 1000; // 25 minutes

async function main() {
  const supabaseAdmin = createScriptSupabase();

  const workerId = process.env.WORKER_ID ?? `local-${process.pid}`;
  const startedAt = Date.now();
  // Failures reach Sentry when SENTRY_DSN is set (a no-op otherwise).
  initWorkerSentry(workerId);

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

  let processed = 0;
  let succeeded = 0;
  let failed = 0;

  while (processed < MAX_JOBS_PER_RUN && Date.now() - startedAt < TIME_BUDGET_MS) {
    const { data: claimed, error: claimError } = await supabaseAdmin.rpc("claim_scan_job", {
      worker_id: workerId,
    });

    if (claimError) {
      console.error("claim_scan_job RPC failed:", claimError.message);
      captureWorkerFatal(new Error(`claim_scan_job RPC failed: ${claimError.message}`), workerId, "claim");
      break;
    }

    const job = claimed?.[0] as
      | { id: string; owner: string; target_url: string; scan_id: string | null; scan_profile: string | null }
      | undefined;
    if (!job) break; // queue is empty

    processed++;
    console.log(`[${workerId}] claimed ${logPrefix(job)} — ${job.target_url}`);

    // One job throwing must not take the rest of the batch down with it (it used
    // to reject main(), which exited the whole worker and left every unclaimed
    // job for the next run): record it against the job and move on.
    let ok = false;
    try {
      ok = await runOne(supabaseAdmin, job, workerId);
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      console.error(`${logPrefix(job)} crashed: ${message}`);
      captureWorkerError(err, jobContext(job, workerId), "run");
      await supabaseAdmin.from("scan_jobs").update({ status: "failed", last_error: message.slice(0, 2000) }).eq("id", job.id);
      if (job.scan_id) {
        await supabaseAdmin.from("scans").update({ status: "failed", error_detail: message.slice(0, 2000) }).eq("id", job.scan_id);
      }
    }
    if (ok) succeeded++;
    else failed++;

    // Threat Watch "Check it's fixed": if this job was a recheck, evaluate the
    // new evidence now. Best-effort: the hourly run settles what this misses.
    try {
      const settled = job.scan_profile === "exposure" ? await settleThreatRecheckForJob(supabaseAdmin, job.id) : null;
      if (settled) console.log(`${logPrefix(job)} Threat Watch recheck settled: ${settled.outcome}`);
    } catch (err) {
      console.warn(`${logPrefix(job)} Threat Watch recheck could not be settled (the hourly run retries): ${(err as Error).message}`);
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
        for (const e of settled.errors) console.warn(`${logPrefix(job)} KEV recheck: ${e}`);
      }
    } catch (err) {
      console.warn(`${logPrefix(job)} KEV recheck could not be settled (the 6-hourly sweep retries): ${(err as Error).message}`);
    }
  }

  console.log(`[${workerId}] done — processed ${processed}, succeeded ${succeeded}, failed ${failed}.`);
  await flushWorkerSentry();
}

type ScanConfig = { profile: ScanProfile; toolOverrides?: Partial<Record<ExtendedToolName, boolean>> };

/**
 * Pure decision logic for "which scan profile/tool-overrides does this job
 * get" — kept separate from resolveScanConfig()'s Supabase fetches so it's
 * unit-testable without a mocked client, the same way ticketLinks.ts's
 * decideTicketAction() is. Precedence:
 *   1. An explicit per-job override (job.scan_profile) wins outright.
 *   2. An on-demand job (job.scan_id preset) always stays "safe" —
 *      unchanged from today's passive-only on-demand behaviour.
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
  job: { scan_id: string | null; scan_profile: string | null },
  target: { scan_profile: string; scan_bundle_id: string | null } | null,
  bundle: { base_profile: string; tool_overrides: Record<string, boolean> } | null,
  recheck: { id: string; reason: string } | null = null
): ScanConfig {
  if (recheck) return recheckScanConfig();
  if (job.scan_profile) return { profile: job.scan_profile as ScanProfile };
  if (job.scan_id) return { profile: "safe" };
  if (target?.scan_bundle_id && bundle) {
    return { profile: bundle.base_profile as ScanProfile, toolOverrides: bundle.tool_overrides };
  }
  return { profile: (target?.scan_profile as ScanProfile) ?? "full" };
}

async function resolveScanConfig(
  supabaseAdmin: SupabaseClient,
  job: { owner: string; target_url: string; scan_id: string | null; scan_profile: string | null }
): Promise<ScanConfig> {
  // Explicit override / on-demand cases never need a target lookup at all.
  if (job.scan_profile || job.scan_id) return decideScanConfig(job, null, null);

  const { data: target } = await supabaseAdmin
    .from("monitored_targets")
    .select("scan_profile, scan_bundle_id")
    .eq("owner", job.owner)
    .eq("target_url", job.target_url)
    .maybeSingle();

  if (!target?.scan_bundle_id) return decideScanConfig(job, target ?? null, null);

  const { data: bundle } = await supabaseAdmin
    .from("scan_bundles")
    .select("base_profile, tool_overrides")
    .eq("id", target.scan_bundle_id)
    .maybeSingle();

  return decideScanConfig(job, target, bundle ?? null);
}

function jobContext(job: { id: string; scan_id: string | null; target_url: string }, workerId: string): JobContext {
  return { workerId, jobId: job.id, scanId: job.scan_id, targetUrl: job.target_url };
}

/** Exported for tests. */
export async function runOne(
  supabaseAdmin: SupabaseClient,
  job: { id: string; owner: string; target_url: string; scan_id: string | null; scan_profile: string | null },
  workerId: string = "local"
): Promise<boolean> {
  // Declared before failJob (which reads it for log prefixes and correlation).
  let scanId = job.scan_id;

  /**
   * `unexpected` marks a failure that is a bug or an outage (the scan engine
   * erroring, a row that could not be created) as opposed to a normal outcome
   * (the domain is no longer verified): only the former goes to Sentry.
   */
  async function failJob(message: string, unexpected = false) {
    console.error(`${logPrefix({ id: job.id, scan_id: scanId ?? job.scan_id })} failed: ${message}`);
    if (unexpected) captureWorkerError(new Error(message), jobContext({ ...job, scan_id: scanId ?? job.scan_id }, workerId), "job");
    await supabaseAdmin.from("scan_jobs").update({ status: "failed", last_error: message }).eq("id", job.id);
    if (job.scan_id) {
      // Mirror the reason onto the scan the owner/admin see (migration 058).
      await supabaseAdmin.from("scans").update({ status: "failed", error_detail: message.slice(0, 2000) }).eq("id", job.scan_id);
    }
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
    await failJob("Domain ownership verification is no longer on file for this target.");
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
    const { data: existing } = await supabaseAdmin.from("scans").select("status").eq("id", scanId).maybeSingle();
    if (existing?.status === "completed" || existing?.status === "rechecked") {
      await supabaseAdmin.from("scan_jobs").update({ status: "completed" }).eq("id", job.id);
      console.log(`${logPrefix({ id: job.id, scan_id: scanId })} skipped — already completed`);
      return true;
    }
  }

  // A Threat Watch recheck runs only its allowlisted checks, whatever the
  // target's own profile says (safeChecks.ts, docs/THREAT-WATCH.md §5.4). Its
  // job always carries the exposure profile, so no other job needs the lookup.
  const threatRecheck = job.scan_profile === "exposure" ? await findThreatRecheckForJob(supabaseAdmin, job.id) : null;
  if (threatRecheck && (await rechecksPaused(supabaseAdmin))) {
    await failJob("Rechecks are switched off.");
    return false;
  }
  // An E-79 recheck job runs only the recheck config (decideScanConfig step 0);
  // its one alert comes from settleRecheckForJob.
  const kevRecheck = job.scan_profile === "exposure" && !threatRecheck ? await findRecheckForJob(supabaseAdmin, job.id) : null;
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
  // AND, when that authorization was signed for an engagement, the target inside
  // the engagement's signed scope, window, testing windows and expiry, with the
  // engagement allowing the offensive profile. The domain-ownership check above
  // already ran. If anything is missing we downgrade to a passive "safe" scan
  // rather than failing the job, and record why. This is the only place the
  // offensive suite is unlocked; a comment used to be the sole "gate".
  //
  // The condition asks enablesOffensiveTools() rather than comparing the
  // profile to "offensive": that comparison missed `ai-pentest`, which enables
  // the same four tools, and would miss a scan bundle whose tool_overrides turn
  // one on over a tame base profile.
  let offensiveRun: { engagementId: string | null } | null = null;
  if (enablesOffensiveTools(scanConfig.profile, scanConfig.toolOverrides)) {
    const requestedProfile = scanConfig.profile;
    const decision = await evaluateOffensiveGate(supabaseAdmin, job.owner, job.target_url);
    await auditOffensiveGate(supabaseAdmin, job, decision, requestedProfile);
    if (!decision.allowed) {
      console.warn(`${logPrefix({ id: job.id, scan_id: scanId ?? job.scan_id })} offensive tools refused for profile "${requestedProfile}" (${describeRefusal(decision)}); downgrading to safe`);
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
    await supabaseAdmin.from("scan_jobs").update({ scan_id: scanId }).eq("id", job.id);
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
      const message = (err as Error).message;
      await supabaseAdmin.from("scans").update({ status: "failed", error_detail: message.slice(0, 2000) }).eq("id", scanId);
      await failJob(message, true);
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
    await supabaseAdmin.from("scan_jobs").update({ status: "completed" }).eq("id", job.id);
    console.log(`${logPrefix({ id: job.id, scan_id: scanId })} completed (recheck: versions only)`);
    return true;
  }

  const runScan = () =>
    executeScan(supabaseAdmin, scanId, job.owner, job.target_url, {
      profile: scanConfig.profile,
      toolOverrides: scanConfig.toolOverrides,
    });
  // An offensive run carries on only while the gate keeps passing: the
  // watchdog asks it again every WATCHDOG_INTERVAL_MS and, the moment it
  // refuses (engagement stopped, authorisation revoked, window or testing
  // window closed, expiry passed, plan lapsed), kills the scan's tool
  // processes and starts no more. executeScan then fails the scan rather than
  // storing partial results.
  const outcome = offensiveRun ? await runOffensiveScan(supabaseAdmin, job, scanId, offensiveRun.engagementId, runScan) : await runScan();
  if (!outcome.ok && offensiveRun && outcome.error.startsWith("Testing was stopped part-way")) {
    await failJob(outcome.error);
    return false;
  }
  if (!outcome.ok) {
    await failJob(outcome.error, true);
    return false;
  }

  await supabaseAdmin.from("scan_jobs").update({ status: "completed" }).eq("id", job.id);
  console.log(`${logPrefix({ id: job.id, scan_id: scanId })} completed — score ${outcome.score}`);
  return true;
}

// Guarded so importing decideScanConfig() from a test doesn't also trigger
// a real run of main() (which would exit the process if SUPABASE_URL isn't
// set) — this is the first script in src/scripts/ that's imported rather
// than only ever executed directly via `tsx`, so no prior file needed this.
// pathToFileURL (not a raw `file://${process.argv[1]}` string) matters on
// Windows, where a naive concatenation gets the drive-letter path format
// and separators wrong.
if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(async (err) => {
    console.error("run-queued-scan-jobs failed:", err);
    captureWorkerFatal(err, process.env.WORKER_ID ?? `local-${process.pid}`, "main");
    await flushWorkerSentry();
    process.exit(1);
  });
}
