// The one email an owner gets when a scan has finally failed (S2).
//
// Claim first, send second: failure_notified_at is set by a conditional update,
// so two workers (or a worker and the sweep) can never both send. The price is
// that an email the provider refuses isn't tried again; the dashboard still
// shows the failure. Never throws, and logs no address, site or error text
// (the Actions logs are public).
import type { SupabaseClient } from "@supabase/supabase-js";
import { escapeHtml, sendEmail } from "./email";
import { MAX_AUTO_RETRIES, customerFailureText } from "./scanFailure";

export type FailedJob = { id: string; owner: string; target_url: string; scan_id: string | null; failure_code: string | null; retry_count: number | null };

const COLUMNS = "id, owner, target_url, scan_id, failure_code, retry_count";

export async function notifyScanFailed(supabase: SupabaseClient, jobId: string, siteUrl: string): Promise<boolean> {
  try {
    const { data } = await supabase
      .from("scan_jobs")
      .update({ failure_notified_at: new Date().toISOString() })
      .eq("id", jobId)
      .eq("status", "failed")
      .is("failure_notified_at", null)
      .not("failure_code", "is", null)
      .select(COLUMNS);
    const job = ((data ?? []) as FailedJob[])[0];
    if (!job) return false;

    // Rechecks report their own outcome (kevRecheck, threatWatch/recheck).
    if (await isRecheck(supabase, job.id)) return false;

    const { data: sub } = await supabase.from("subscriptions").select("notify_email").eq("owner", job.owner).maybeSingle();
    if (sub?.notify_email === false) return false;
    const { data: user } = await supabase.from("users").select("email").eq("id", job.owner).maybeSingle();
    if (!user?.email) return false;

    const result = await sendEmail({ to: user.email as string, ...buildScanFailedEmail(job, siteUrl) });
    if (!result.ok) console.error(`[scanFailureEmail] job ${job.id}: the email was not accepted`);
    return result.ok;
  } catch {
    console.error(`[scanFailureEmail] job ${jobId}: could not send the failure email`);
    return false;
  }
}

/** Failures recorded without an email: those reset_stale_scan_jobs() gave up on, or a worker that died in between. */
export async function sweepScanFailures(supabase: SupabaseClient, siteUrl: string): Promise<number> {
  const { data } = await supabase.from("scan_jobs").select("id").eq("status", "failed").not("failure_code", "is", null).is("failure_notified_at", null).limit(50);
  let sent = 0;
  for (const { id } of (data ?? []) as Array<{ id: string }>) if (await notifyScanFailed(supabase, id, siteUrl)) sent++;
  return sent;
}

export async function isRecheck(supabase: SupabaseClient, jobId: string): Promise<boolean> {
  const [kev, threat] = await Promise.all([
    supabase.from("exposure_rechecks").select("id").eq("scan_job_id", jobId).limit(1),
    supabase.from("threat_rechecks").select("id").eq("scan_job_id", jobId).limit(1),
  ]);
  return Boolean(kev.data?.length || threat.data?.length);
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
        You can turn scan emails off in your dashboard notification settings.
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
