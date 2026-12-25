// PUT /api/findings/status — move one finding to a status (migration 091,
// docs/FINDING-WORKFLOW.md): open, in progress, mitigated, awaiting
// validation, or a triage decision (accepted risk, false positive, not
// applicable, snoozed — each with a reason). Session or API key. What a
// status means, which moves are allowed and how they sit beside the scanner
// is decided in src/lib/findingStatus.ts, not here.
//
//   PUT { targetHost, checkId, status, reason?, expiresAt?, from?, account? }
//     from     — the status the caller last saw; if the finding has moved
//                since, 409 { code: "stale", current } and nothing changes.
//     account  — a team owner's id (session only; admin/developer roles).
//   → 200 { item: { targetHost, checkId, status, since, stillDetected } }
//
// A refused move ("resolved" either way, or no change) is 409 with a `code`;
// a bad reason or expiry is 400. Writes use the service role and are audited
// as finding.status_changed. Before migration 091 this answers 503.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { isMissingSchemaError } from "@/lib/dbErrors";
import { resolveFindingAccount } from "@/lib/findingAccess";
import { FINDING_STATUSES, effectiveStatus, isFindingStatus, planStatusWrite, transitionProblem, type FindingStatus, type StatusInputs } from "@/lib/findingStatus";
import { TRIAGE_COLUMNS, normaliseTriageHost, type TriageDbRow } from "@/lib/findingTriage";
import { WORK_STATUS_COLUMNS, type WorkStatusRow } from "@/lib/findingWork";
import { parseBody } from "@/lib/validate";

const ROUTE = "findings/status";
const MIGRATION_PENDING = "Finding statuses aren't enabled on this server yet (database migration 091 pending).";

const status = z.custom<FindingStatus>(isFindingStatus, `must be one of: ${FINDING_STATUSES.join(", ")}`);

const schema = z.object({
  targetHost: z.string().min(1).max(2048),
  checkId: z.string().trim().min(1, "is required").max(500),
  status,
  reason: z.string().max(4000).nullable().optional(),
  expiresAt: z.string().max(64).nullable().optional(),
  from: status.optional(),
  account: z.string().max(64).optional(),
});

type DbError = { code?: string; message: string } | null;

async function single<T>(table: string, columns: string, owner: string, host: string, checkId: string): Promise<{ row: T | null; error: DbError }> {
  const { data, error } = await supabaseAdmin
    .from(table)
    .select(columns)
    .eq("owner", owner)
    .eq("target_host", host)
    .eq("check_id", checkId)
    .maybeSingle();
  return { row: (data as T | null) ?? null, error };
}

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "PUT") {
    res.setHeader("Allow", "PUT");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Unauthorized" });

  const input = parseBody(schema, req.body, res);
  if (!input) return;
  const host = normaliseTriageHost(input.targetHost);
  if (!host) return res.status(400).json({ error: "targetHost: is not a valid host name" });

  const account = await resolveFindingAccount(supabaseAdmin, caller, input.account, "act");
  if (!account.ok) return res.status(account.status).json({ error: account.error });
  const owner = account.ownerId;
  const checkId = input.checkId;

  const [lifecycle, triage, work] = await Promise.all([
    single<{ resolved_at: string | null; last_seen_at: string | null }>("finding_lifecycle", "resolved_at, last_seen_at", owner, host, checkId),
    single<TriageDbRow>("finding_triage", TRIAGE_COLUMNS, owner, host, checkId),
    single<WorkStatusRow>("finding_work_status", WORK_STATUS_COLUMNS, owner, host, checkId),
  ]);
  if (work.error && isMissingSchemaError(work.error)) return res.status(503).json({ error: MIGRATION_PENDING });
  const failed = lifecycle.error ?? triage.error ?? work.error;
  if (failed) return respondInternalError(res, ROUTE, failed);

  const now = new Date();
  const inputs: StatusInputs = { lifecycle: lifecycle.row, triage: triage.row, work: work.row };
  const current = effectiveStatus(inputs, now);
  if (input.from && input.from !== current.status) {
    return res.status(409).json({ error: "This finding's status changed since you loaded it.", code: "stale", current: current.status });
  }

  const change = { reason: input.reason ?? null, expiresAt: input.expiresAt ?? null };
  const problem = transitionProblem(current.status, input.status, change, now);
  if (problem) {
    const status = problem.code === "reason" || problem.code === "expiry" ? 400 : 409;
    return res.status(status).json({ error: problem.message, code: problem.code });
  }

  const plan = planStatusWrite(input.status as Exclude<FindingStatus, "resolved">, change);
  const key = { owner, target_host: host, check_id: checkId };
  const stamp = now.toISOString();
  let newTriage: TriageDbRow | null = triage.row;
  let newWork: WorkStatusRow | null = work.row;

  // Order matters only if a step fails part-way: triage outranks a work
  // status, so write a new triage row before removing the work row, and
  // remove a triage row before writing a work status. Either way a failure
  // leaves the finding showing a status somebody actually set.
  const steps: Array<() => Promise<DbError>> = [];
  const removeTriage = async () => {
    const { error } = await supabaseAdmin.from("finding_triage").delete().eq("owner", owner).eq("target_host", host).eq("check_id", checkId);
    if (!error) newTriage = null;
    return error;
  };
  const removeWork = async () => {
    const { error } = await supabaseAdmin.from("finding_work_status").delete().eq("owner", owner).eq("target_host", host).eq("check_id", checkId);
    if (!error) newWork = null;
    return error;
  };
  if (plan.upsertTriage) {
    const decision = plan.upsertTriage;
    steps.push(async () => {
      const { data, error } = await supabaseAdmin
        .from("finding_triage")
        .upsert(
          {
            ...key,
            state: decision.state,
            reason: decision.reason,
            expires_at: decision.expiresAt ? new Date(decision.expiresAt).toISOString() : null,
            created_by: caller.ownerId,
            updated_at: stamp,
          },
          { onConflict: "owner,target_host,check_id" }
        )
        .select(TRIAGE_COLUMNS)
        .maybeSingle();
      if (!error) newTriage = data as TriageDbRow | null;
      return error;
    });
  }
  if (plan.deleteTriage && triage.row) steps.push(removeTriage);
  if (plan.upsertWork) {
    const status = plan.upsertWork;
    steps.push(async () => {
      const { data, error } = await supabaseAdmin
        .from("finding_work_status")
        .upsert({ ...key, status, set_by: caller.ownerId, set_at: stamp }, { onConflict: "owner,target_host,check_id" })
        .select(WORK_STATUS_COLUMNS)
        .maybeSingle();
      if (!error) newWork = data as WorkStatusRow | null;
      return error;
    });
  }
  if (plan.deleteWork && work.row) steps.push(removeWork);

  for (const step of steps) {
    const error = await step();
    if (error) {
      if (isMissingSchemaError(error)) return res.status(503).json({ error: MIGRATION_PENDING });
      return respondInternalError(res, ROUTE, error, { publicMessage: "Could not save the status" });
    }
  }

  await logAuditEvent(supabaseAdmin, {
    actorId: caller.ownerId,
    ownerId: owner,
    action: "finding.status_changed",
    resourceType: "finding",
    resourceId: `${host}/${checkId}`,
    metadata: {
      via: caller.via,
      owner,
      host,
      check_id: checkId,
      from: current.status,
      to: input.status,
      ...(plan.upsertTriage ? { reason: plan.upsertTriage.reason.slice(0, 200), expires_at: plan.upsertTriage.expiresAt } : {}),
    },
  });

  const after = effectiveStatus({ lifecycle: lifecycle.row, triage: newTriage, work: newWork }, now);
  return res.status(200).json({
    item: { targetHost: host, checkId, status: after.status, since: after.since, stillDetected: after.stillDetected },
  });
}
