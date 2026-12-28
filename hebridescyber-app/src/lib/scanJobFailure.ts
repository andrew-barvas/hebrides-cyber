// Settles a failed scan_jobs row: back in the queue for a later try, or failed
// for good with the owner told once (S2). The rules are in scanFailure.ts.
//
// Both writes only apply while the job is still 'running', so a job an admin
// cancelled part-way stays cancelled. The requeue also checks no_auto_retry and
// the retry count in the database, so neither the ban on repeating an offensive
// run nor the cap of two rests on this process's memory.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "./dbErrors";
import { CANCELLED_DETAIL, classifyScanFailure, decideRetry, type FailureClass, type ScanFailureCode } from "./scanFailure";
import { isRecheck, notifyScanFailed } from "./scanFailureEmail";

/** A scan that finished stays finished, whatever happens to a second job for it: "queued" would run it again. */
const updateUnfinishedScan = (supabase: SupabaseClient, scanId: string, values: Record<string, unknown>) =>
  supabase.from("scans").update(values).eq("id", scanId).neq("status", "completed").neq("status", "rechecked");

export type SettledFailure = { retryAt: number | null; code: ScanFailureCode };

export async function settleFailedJob(
  supabase: SupabaseClient,
  job: { id: string; owner: string; target_url: string },
  message: string,
  options: {
    /** Set by a caller that knows it refused, so the message needn't be read. */
    failure?: FailureClass;
    /** Did this job ask for an offensive-only tool? A rejection counts as yes. */
    offensive: () => Promise<boolean>;
    siteUrl: string;
    now: () => number;
  },
): Promise<SettledFailure> {
  const failure = options.failure ?? classifyScanFailure(message);
  const { data: row } = await supabase.from("scan_jobs").select("retry_count, no_auto_retry").eq("id", job.id).maybeSingle();
  const { data: link, error: linkError } = await supabase.from("scan_jobs").select("scan_id").eq("id", job.id).maybeSingle();
  const scanId = (link?.scan_id as string | null | undefined) ?? null;
  const retryCount = (row?.retry_count as number | null | undefined) ?? null;
  const offensive = row?.no_auto_retry === true || (failure.temporary && (await options.offensive().catch(() => true)));

  // An unreadable retry count can't be capped, so it isn't retried.
  const decision = retryCount === null ? ({ retry: false } as const) : decideRetry({ temporary: failure.temporary, offensive, retryCount });
  if (decision.retry && retryCount !== null) {
    const retryAt = options.now() + decision.delayMs;
    const { data: requeued, error: requeueError } = await supabase
      .from("scan_jobs")
      .update({ status: "pending", claimed_at: null, claimed_by: null, last_error: message.slice(0, 2000), retry_count: retryCount + 1, run_after: new Date(retryAt).toISOString() })
      .eq("id", job.id)
      .eq("status", "running")
      .eq("no_auto_retry", false)
      .eq("retry_count", retryCount)
      .select("id");
    if (requeueError) console.error(`[job ${job.id}] could not be queued again, so it is failed for good: ${requeueError.message}`);
    if (requeued?.length) {
      if (scanId) {
        await updateUnfinishedScan(supabase, scanId, { status: "queued", error_detail: null });
        // Cancelled between those two writes: the cancel ended the job, so the scan stays ended too.
        const { data: after, error: afterError } = await supabase.from("scan_jobs").select("failure_code").eq("id", job.id).maybeSingle();
        // Not knowing leaves the scan queued: the job row still decides whether it runs, and cancelling again puts the scan right.
        if (afterError) console.error(`[job ${job.id}] couldn't check for a cancel while queueing the retry: ${afterError.message}`);
        if (after?.failure_code === "cancelled") await updateUnfinishedScan(supabase, scanId, { status: "failed", error_detail: CANCELLED_DETAIL });
      }
      return { retryAt, code: failure.code };
    }
  }

  const code: ScanFailureCode = failure.temporary && offensive ? "test_not_repeated" : failure.code;
  await failForGood(supabase, job, { id: scanId, known: !linkError }, message, code, options.siteUrl);
  return { retryAt: null, code };
}

async function failForGood(
  supabase: SupabaseClient,
  job: { id: string; owner: string; target_url: string },
  scanLink: { id: string | null; known: boolean },
  message: string,
  code: ScanFailureCode,
  siteUrl: string,
): Promise<void> {
  const final = { status: "failed", last_error: message.slice(0, 2000) };
  const write = (values: Record<string, unknown>) => supabase.from("scan_jobs").update(values).eq("id", job.id).eq("status", "running").select("id");
  let { data, error } = await write({ ...final, failure_code: code });
  // Before migration 108 the job still has to end.
  if (isMissingSchemaError(error)) ({ data, error } = await write(final));
  if (error) console.error(`[job ${job.id}] its failure could not be recorded (the stale-job recovery picks it up)`);
  if (!data?.length) return;

  const scan = { status: "failed", error_detail: final.last_error };
  if (scanLink.id) {
    await updateUnfinishedScan(supabase, scanLink.id, scan);
  } else if (scanLink.known && !(await isRecheck(supabase, job.id))) {
    // A scheduled scan that never started has no scan yet: add one, or the
    // dashboard would show nothing at all.
    const { data: created } = await supabase.from("scans").insert({ owner: job.owner, target_url: job.target_url, owner_verified: false, ...scan }).select("id").single();
    if (created) await supabase.from("scan_jobs").update({ scan_id: created.id, scan_created_by_worker: true }).eq("id", job.id);
  }
  await notifyScanFailed(supabase, job.id, siteUrl);
}
