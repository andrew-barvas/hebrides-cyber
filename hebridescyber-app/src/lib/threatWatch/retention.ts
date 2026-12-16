// Threat Watch retention (docs/THREAT-WATCH.md §10.6), run by
// src/scripts/cleanup-retention.ts:
//   - threat_eval_jobs: 14 days after they finished (done or failed);
//   - closed exposures (Fixed, or No longer seen): 365 days after closing,
//     with their history, risk acceptances, checklist and rechecks (all
//     cascade from the exposure). An asset that is
//     still there is simply re-assessed as a quiet Not seen baseline.
//   - webhook_deliveries: 30 days (migration 094, §7.3);
//   - personal saved views whose maker has deleted their login (migration
//     099): nobody can see them again. Shared ones stay with the team.
// Open exposures and their history stay while the asset exists. Before
// migrations 092/093/094 this is a no-op.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "../dbErrors";
import { deleteOldDeliveries } from "../webhookQueue";
import { CLOSED_STATUSES } from "./transitions";

export const EVAL_JOB_RETENTION_DAYS = 14;
export const CLOSED_EXPOSURE_RETENTION_DAYS = 365;
const DAY_MS = 24 * 60 * 60 * 1000;

export type ThreatWatchRetention = { jobsDeleted: number; exposuresDeleted: number; deliveriesDeleted: number; viewsDeleted: number; errors: string[] };

export async function applyThreatWatchRetention(supabase: SupabaseClient, now: Date = new Date()): Promise<ThreatWatchRetention> {
  const out: ThreatWatchRetention = { jobsDeleted: 0, exposuresDeleted: 0, deliveriesDeleted: 0, viewsDeleted: 0, errors: [] };
  const before = (days: number) => new Date(now.getTime() - days * DAY_MS).toISOString();

  const jobs = await supabase.from("threat_eval_jobs").delete().in("status", ["done", "failed"]).lt("finished_at", before(EVAL_JOB_RETENTION_DAYS)).select("id");
  if (jobs.error) {
    if (!isMissingSchemaError(jobs.error)) out.errors.push(`threat_eval_jobs cleanup failed: ${jobs.error.message}`);
  } else out.jobsDeleted = (jobs.data ?? []).length;

  const closed = await supabase.from("threat_exposures").delete().in("status", [...CLOSED_STATUSES]).lt("last_changed_at", before(CLOSED_EXPOSURE_RETENTION_DAYS)).select("id");
  if (closed.error) {
    if (!isMissingSchemaError(closed.error)) out.errors.push(`threat_exposures cleanup failed: ${closed.error.message}`);
  } else out.exposuresDeleted = (closed.data ?? []).length;

  const deliveries = await deleteOldDeliveries(supabase, now);
  if (deliveries.error) {
    if (!/webhook_deliveries|does not exist|schema cache/i.test(deliveries.error)) out.errors.push(`webhook_deliveries cleanup failed: ${deliveries.error}`);
  } else out.deliveriesDeleted = deliveries.deleted;

  const views = await supabase.from("saved_views").delete().is("created_by", null).eq("shared", false).select("id");
  if (views.error) {
    if (!isMissingSchemaError(views.error)) out.errors.push(`saved_views cleanup failed: ${views.error.message}`);
  } else out.viewsDeleted = (views.data ?? []).length;

  return out;
}
