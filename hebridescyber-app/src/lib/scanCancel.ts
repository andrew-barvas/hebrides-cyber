// Cancelling a scan (SC-20).
//
// A job that hasn't started is failed on the spot. A running one belongs to a
// worker on another machine, so it is only asked: the worker looks every few
// seconds and halts the run (toolHalt.ts), which kills its tools and fails the
// scan before any result is stored. A cancelled scan therefore never marks a
// finding fixed.
import type { SupabaseClient } from "@supabase/supabase-js";
import { CANCELLED_DETAIL } from "./scanFailure";
import { isRecheck } from "./scanFailureEmail";
import type { HaltController } from "./toolHalt";

export const CANCEL_POLL_MS = 10_000;

/** cancelled: it never started. stopping: the worker has been asked. finished: too late. unstarted: nothing was ever queued. recheck: not a scan. */
export type CancelState = "cancelled" | "stopping" | "finished" | "unstarted" | "recheck";

/** Throws, with the database's own code, when it can't answer. */
export async function requestCancel(supabase: SupabaseClient, scanId: string, now: Date): Promise<CancelState> {
  const { data: scan, error: readError } = await supabase.from("scans").select("status").eq("id", scanId).maybeSingle();
  if (readError) throw failure(readError);
  // Results are stored before the job ends, while its emails go out.
  if (scan?.status === "completed" || scan?.status === "rechecked") return "finished";

  const { data, error } = await supabase.from("scan_jobs").select("id, status, failure_code").eq("scan_id", scanId).order("created_at", { ascending: false }).limit(10);
  if (error) throw failure(error);
  const jobs = (data ?? []) as Array<{ id: string; status: string; failure_code: string | null }>;
  const live = jobs.filter((j) => j.status === "pending" || j.status === "running");
  if (live.length === 0) {
    if (jobs.length === 0) return "unstarted";
    // The job failed or was cancelled, and then the scan couldn't be ended: nothing else will end it.
    if (jobs[0].status !== "failed" || scan?.status === "failed") return "finished";
    return endScan(supabase, scanId);
  }
  for (const j of live) if (await isRecheck(supabase, j.id, true)) return "recheck";

  // Asked first, so a job that is claimed or put back in the queue between
  // these two writes is still caught: the worker looks before it starts one.
  const { data: asked, error: askError } = await supabase
    .from("scan_jobs")
    .update({ cancel_requested_at: now.toISOString() })
    .eq("scan_id", scanId)
    .in("status", ["pending", "running"])
    .select("id");
  if (askError) throw failure(askError);
  if (!asked?.length) return "finished";

  const { data: ended, error: endError } = await supabase
    .from("scan_jobs")
    // Marked as notified: they know, so nobody emails them that it failed.
    .update({ status: "failed", failure_code: "cancelled", last_error: CANCELLED_DETAIL, failure_notified_at: now.toISOString() })
    .eq("scan_id", scanId)
    .eq("status", "pending")
    .select("id");
  if (endError) throw failure(endError);
  if ((ended?.length ?? 0) < asked.length) return "stopping";
  return endScan(supabase, scanId);
}

const failure = (e: { message: string; code?: string }) => Object.assign(new Error(e.message), { code: e.code });

async function endScan(supabase: SupabaseClient, scanId: string): Promise<CancelState> {
  const { error } = await supabase.from("scans").update({ status: "failed", error_detail: CANCELLED_DETAIL }).eq("id", scanId).neq("status", "completed").neq("status", "rechecked");
  if (error) throw failure(error);
  return "cancelled";
}

/** Has the customer cancelled this job? An unreadable answer is no: the scan they asked for carries on. */
export async function cancelRequested(supabase: SupabaseClient, jobId: string): Promise<boolean> {
  try {
    const { data, error } = await supabase.from("scan_jobs").select("cancel_requested_at").eq("id", jobId).maybeSingle();
    return !error && Boolean((data as { cancel_requested_at?: string | null } | null)?.cancel_requested_at);
  } catch {
    return false;
  }
}

/** Halts the run once its customer cancels it. */
export function watchForCancel(supabase: SupabaseClient, jobId: string, controller: HaltController, intervalMs: number = CANCEL_POLL_MS): { stop: () => void } {
  let asking = false;
  const timer = setInterval(async () => {
    if (asking) return;
    asking = true;
    const yes = await cancelRequested(supabase, jobId);
    asking = false;
    if (!yes) return;
    clearInterval(timer);
    controller.halt("the scan was cancelled");
  }, intervalMs);
  timer.unref?.();
  return { stop: () => clearInterval(timer) };
}
