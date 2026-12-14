// The Threat Watch evaluation queue (docs/THREAT-WATCH.md §10.1, §10.2):
// threat_eval_jobs, claimed with FOR UPDATE SKIP LOCKED by
// claim_threat_eval_jobs() (migration 093). Matching never runs in a
// request: routes and other jobs only enqueue.
//
// Job kinds:
//   owner           re-evaluate one account against every published threat
//   threat_version  a newly published version: fans out one owner job per account
//
// Every job has a key (jobKey) that is unique in the table, so enqueuing the
// same work twice is a no-op.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "../dbErrors";

export type EvalJobKind = "owner" | "threat_version";

export type EvalJobInput = { kind: EvalJobKind; owner?: string | null; threatId?: string | null; catalogueVersion?: number | null; input?: string };

export type EvalJob = {
  id: string;
  kind: EvalJobKind;
  owner: string | null;
  threat_id: string | null;
  catalogue_version: number | null;
  input_hash: string;
  attempts: number;
};

/** After this many attempts a failing job stays failed. */
export const MAX_ATTEMPTS = 3;

/** kind|owner|threat|version|input: the job's identity. */
export function jobKey(j: EvalJobInput): string {
  return [j.kind, j.owner ?? "", j.threatId ?? "", j.catalogueVersion ?? "", j.input ?? ""].join("|").slice(0, 400);
}

export function jobRow(j: EvalJobInput) {
  return {
    kind: j.kind,
    owner: j.owner ?? null,
    threat_id: j.threatId ?? null,
    catalogue_version: j.catalogueVersion ?? null,
    input_hash: (j.input ?? "").slice(0, 200),
    job_key: jobKey(j),
  };
}

export type EnqueueResult = { ok: true; migrationPending: boolean } | { ok: false; error: string };

/** Adds jobs; ones already queued (or done) with the same key are skipped. */
export async function enqueueEvalJobs(supabase: SupabaseClient, jobs: EvalJobInput[]): Promise<EnqueueResult> {
  const rows = [...new Map(jobs.map((j) => [jobKey(j), jobRow(j)])).values()];
  for (let i = 0; i < rows.length; i += 500) {
    const { error } = await supabase.from("threat_eval_jobs").upsert(rows.slice(i, i + 500), { onConflict: "job_key", ignoreDuplicates: true });
    if (error) {
      if (isMissingSchemaError(error)) return { ok: true, migrationPending: true };
      return { ok: false, error: `Could not queue Threat Watch jobs: ${error.message}` };
    }
  }
  return { ok: true, migrationPending: false };
}

export async function claimEvalJobs(supabase: SupabaseClient, worker: string, limit: number): Promise<EvalJob[]> {
  const { data, error } = await supabase.rpc("claim_threat_eval_jobs", { p_worker: worker, p_limit: limit });
  if (error) throw new Error(`Could not claim Threat Watch jobs: ${error.message}`);
  return (data ?? []) as EvalJob[];
}

/**
 * Marks a job done. A failed job stays "running" with its error, so this run
 * doesn't take it again; claim_threat_eval_jobs() hands it to a later run
 * after 30 minutes. After MAX_ATTEMPTS it is failed for good.
 */
export function finishPatch(job: Pick<EvalJob, "attempts">, error: string | null, now: string): Record<string, unknown> {
  if (!error) return { status: "done", last_error: null, finished_at: now };
  if (job.attempts >= MAX_ATTEMPTS) return { status: "failed", last_error: error.slice(0, 1000), finished_at: now };
  return { last_error: error.slice(0, 1000) };
}

export async function finishEvalJob(supabase: SupabaseClient, job: EvalJob, error: string | null, now: string): Promise<string | null> {
  const patch = finishPatch(job, error, now);
  const { error: writeError } = await supabase.from("threat_eval_jobs").update(patch).eq("id", job.id);
  return writeError ? `Could not finish Threat Watch job ${job.id}: ${writeError.message}` : null;
}
