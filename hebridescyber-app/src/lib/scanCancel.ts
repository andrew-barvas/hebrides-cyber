// Cancelling a scan (SC-20).
//
// A job that hasn't started is failed on the spot. A running one belongs to a
// worker on another machine, so it is only asked: the worker looks every few
// seconds and halts the run (toolHalt.ts), which kills its tools and fails the
// scan before any result is stored. A cancelled scan therefore never marks a
// finding fixed.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isRecheck } from "./scanFailureEmail";
import type { HaltController } from "./toolHalt";

export const CANCEL_POLL_MS = 10_000;

/** cancelled: it never started. stopping: the worker has been asked. finished: too late. recheck: not a scan. */
export type CancelState = "cancelled" | "stopping" | "finished" | "recheck";

const DETAIL = "Cancelled by the customer.";

/** Throws when the database can't answer. */
export async function requestCancel(supabase: SupabaseClient, scanId: string, now: Date): Promise<CancelState> {
  const { data: jobs, error } = await supabase.from("scan_jobs").select("id").eq("scan_id", scanId).in("status", ["pending", "running"]).limit(10);
  if (error) throw new Error(error.message);
  if (!jobs?.length) return "finished";
  for (const j of jobs as Array<{ id: string }>) if (await isRecheck(supabase, j.id)) return "recheck";

  // Asked first, so a job that is claimed or put back in the queue between
  // these two writes is still caught: the worker looks before it starts one.
  const { data: asked, error: askError } = await supabase
    .from("scan_jobs")
    .update({ cancel_requested_at: now.toISOString() })
    .eq("scan_id", scanId)
    .in("status", ["pending", "running"])
    .select("id");
  if (askError) throw new Error(askError.message);
  if (!asked?.length) return "finished";

  const { data: ended, error: endError } = await supabase
    .from("scan_jobs")
    // Marked as notified: they know, so nobody emails them that it failed.
    .update({ status: "failed", failure_code: "cancelled", last_error: DETAIL, failure_notified_at: now.toISOString() })
    .eq("scan_id", scanId)
    .eq("status", "pending")
    .select("id");
  if (endError) throw new Error(endError.message);
  if ((ended?.length ?? 0) < asked.length) return "stopping";

  const { error: scanError } = await supabase.from("scans").update({ status: "failed", error_detail: DETAIL }).eq("id", scanId).neq("status", "completed").neq("status", "rechecked");
  if (scanError) throw new Error(scanError.message);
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
