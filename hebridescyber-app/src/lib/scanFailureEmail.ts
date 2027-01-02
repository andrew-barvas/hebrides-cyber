// The one email an owner gets when a scan has finally failed (S2), and the
// scan.failed webhook event that goes with it.
//
// One per site, too: once an email about a site has gone out, later failures of
// it are silent until a scan of it finishes. Without that, a site that is down
// under a daily schedule means a daily email.
//
// Claim first, send second: failure_notified_at is set by a conditional update,
// so two workers (or a worker and the sweep) can never both send. The price is
// that an email the provider refuses isn't tried again for that job; the
// dashboard still shows the failure, and the site's next failure is emailed. Never throws, and logs no address, site or error text
// (the Actions logs are public).
import type { SupabaseClient } from "@supabase/supabase-js";
import { escapeHtml } from "./email";
import { sendEmailOrKeep } from "./emailWaiting";
import { queueScanFailed } from "./scanEvents";
import { MAX_AUTO_RETRIES, customerFailureText } from "./scanFailure";
import { recordNotice } from "./notices";

export type FailedJob = { id: string; owner: string; target_url: string; scan_id: string | null; failure_code: string | null; retry_count: number | null };

const COLUMNS = "id, owner, target_url, scan_id, failure_code, retry_count";

export async function notifyScanFailed(supabase: SupabaseClient, jobId: string, siteUrl: string): Promise<boolean> {
  try {
    // The webhook event goes first: if this worker dies here, the job is still
    // unclaimed and the sweep tries again, and the event's id stops a repeat.
    const { data: found, error: findError } = await supabase.from("scan_jobs").select(`${COLUMNS}, cancel_requested_at`).eq("id", jobId).eq("status", "failed").is("failure_notified_at", null).not("failure_code", "is", null).maybeSingle();
    if (findError) throw new Error(findError.message);
    const failed = found as (FailedJob & { cancel_requested_at: string | null }) | null;
    if (!failed) return false;
    const quiet = await staysQuiet(supabase, failed);
    // Every failure, whatever the email switch says: a webhook has its own subscription.
    if (!quiet) await queueScanFailed(supabase, failed);
    // Who to email is read before the job is claimed: found out afterwards, a
    // failed read would leave it marked as told with nobody told.
    const to = quiet ? null : await emailFor(supabase, failed.owner);

    const { data, error: claimError } = await supabase
      .from("scan_jobs")
      .update({ failure_notified_at: new Date().toISOString() })
      .eq("id", jobId)
      .eq("status", "failed")
      .is("failure_notified_at", null)
      .not("failure_code", "is", null)
      .select(COLUMNS);
    if (claimError) throw new Error(claimError.message);
    const job = ((data ?? []) as FailedJob[])[0];
    if (!job || !to || (await alreadyTold(supabase, job))) return false;

    const message = buildScanFailedEmail(job, siteUrl);
    await recordNotice(supabase, { owner: job.owner, kind: "scan-failed", title: message.subject, path: job.scan_id ? `/dashboard/scans/${job.scan_id}` : "/dashboard/scans" });
    const result = await sendEmailOrKeep(supabase, { owner: job.owner, person: job.owner, email: to }, message);
    if (result.ok) await supabase.from("scan_jobs").update({ failure_emailed_at: new Date().toISOString() }).eq("id", job.id);
    else console.error(`[scanFailureEmail] job ${job.id}: the email was not accepted`);
    return result.ok;
  } catch {
    console.error(`[scanFailureEmail] job ${jobId}: could not send the failure email`);
    return false;
  }
}

/** Null when they switched these emails off or have no address. Throws when it can't tell. */
async function emailFor(supabase: SupabaseClient, owner: string): Promise<string | null> {
  const { data: sub, error: subError } = await supabase.from("subscriptions").select("notify_email").eq("owner", owner).maybeSingle();
  if (subError) throw new Error(subError.message);
  if (sub?.notify_email === false) return null;
  const { data: user, error: userError } = await supabase.from("users").select("email").eq("id", owner).maybeSingle();
  if (userError) throw new Error(userError.message);
  return (user?.email as string | null | undefined) ?? null;
}

/** Failures nobody is told about. Throws when it can't tell, which leaves the job for the next sweep. */
async function staysQuiet(supabase: SupabaseClient, job: FailedJob & { cancel_requested_at: string | null }): Promise<boolean> {
  // They stopped it themselves, or asked to just before its worker died.
  if (job.failure_code === "cancelled" || job.cancel_requested_at) return true;
  // Or marked the site as not to be tested after the scan was queued.
  if (job.failure_code === "off_limits") return true;
  // Rechecks report their own outcome (kevRecheck, threatWatch/recheck, the finding itself).
  if (await isRecheck(supabase, job.id, true)) return true;
  if (!job.scan_id) return false;
  // The scan finished and its job was never closed: nothing failed.
  const { data, error } = await supabase.from("scans").select("status").eq("id", job.scan_id).maybeSingle();
  if (error) throw new Error(error.message);
  return data?.status === "completed" || data?.status === "rechecked";
}

/**
 * Has the owner been emailed about this site since a scan of it last finished?
 * An unreadable answer counts as no: a second email is better than none. Two
 * scans of one site failing at the same moment can still send one each.
 */
async function alreadyTold(supabase: SupabaseClient, job: FailedJob): Promise<boolean> {
  // Both queries are written out in full so unpagedReads.test.ts can see their .limit(1).
  const { data: emailed } = await supabase.from("scan_jobs").select("created_at").eq("owner", job.owner).eq("target_url", job.target_url).neq("id", job.id)
    .eq("status", "failed").not("failure_emailed_at", "is", null).order("created_at", { ascending: false }).limit(1);
  const since = (emailed as Array<{ created_at: string }> | null)?.[0]?.created_at;
  if (!since) return false;
  const { data: finished, error } = await supabase.from("scan_jobs").select("created_at").eq("owner", job.owner).eq("target_url", job.target_url).neq("id", job.id)
    .eq("status", "completed").gte("created_at", since).limit(1);
  return !error && !finished?.length;
}

/** Failures recorded without an email: those reset_stale_scan_jobs() gave up on, or a worker that died in between. */
export async function sweepScanFailures(supabase: SupabaseClient, siteUrl: string): Promise<number> {
  const { data, error } = await supabase.from("scan_jobs").select("id").eq("status", "failed").not("failure_code", "is", null).is("failure_notified_at", null).limit(50);
  // The worker calls this before it scans, so it carries on; the next run sweeps again.
  if (error) console.error("[scanFailureEmail] could not look for failed scans nobody was told about:", error.message);
  let sent = 0;
  for (const { id } of (data ?? []) as Array<{ id: string }>) if (await notifyScanFailed(supabase, id, siteUrl)) sent++;
  return sent;
}

/** An unreadable answer is no. `strict` throws instead, for a caller that would lose an answer by guessing. */
export async function isRecheck(supabase: SupabaseClient, jobId: string, strict = false): Promise<boolean> {
  const [kev, threat, finding] = await Promise.all([
    supabase.from("exposure_rechecks").select("id").eq("scan_job_id", jobId).limit(1),
    supabase.from("threat_rechecks").select("id").eq("scan_job_id", jobId).limit(1),
    supabase.from("scan_jobs").select("id").eq("id", jobId).not("retest_check_ids", "is", null).limit(1),
  ]);
  const failed = kev.error ?? threat.error ?? finding.error;
  if (strict && failed) throw new Error(failed.message);
  return Boolean(kev.data?.length || threat.data?.length || finding.data?.length);
}

export function buildScanFailedEmail(job: FailedJob, siteUrl: string): { subject: string; html: string } {
  const host = hostnameOf(job.target_url);
  const tries = Math.min(job.retry_count ?? 0, MAX_AUTO_RETRIES);
  const retried = tries > 0 ? ` We tried again ${tries === 1 ? "once" : "twice"} without success.` : "";
  const link = `${siteUrl}/dashboard/scans${job.scan_id ? `/${encodeURIComponent(job.scan_id)}` : ""}`;
  return {
    subject: `Scan didn't finish: ${host}`,
    html: `
    <div style="font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;max-width:560px;margin:0 auto;color:#111827;">
      <h2 style="margin:0 0 8px;font-size:20px;">Scan didn't finish: ${escapeHtml(host)}</h2>
      <p style="margin:0 0 16px;font-size:14px;">${escapeHtml(customerFailureText(job.failure_code) + retried)}</p>
      <p style="margin:0 0 24px;">
        <a href="${escapeHtml(link)}" style="display:inline-block;background:#111827;color:#ffffff;padding:10px 20px;border-radius:6px;text-decoration:none;font-size:14px;">
          Open your dashboard
        </a>
      </p>
      <p style="margin:0;color:#9ca3af;font-size:12px;">
        We won't email you about this site again until a scan of it finishes. You can turn scan emails off in your dashboard notification settings.
      </p>
    </div>
  `,
  };
}

function hostnameOf(url: string): string {
  try {
    return new URL(url).hostname;
  } catch {
    return "your site";
  }
}
