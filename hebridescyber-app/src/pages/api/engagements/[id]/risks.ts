// /api/engagements/<id>/risks — findings the customer has decided not to fix for
// now (src/lib/engagementRisks.ts, migration 171).
//   GET  → { findings, canDecide }
//   POST { action: "accept", findingId, reason, name, role, reviewOn, agree: true }
//   POST { action: "end", decisionId }
// The engagement's owner and admins, session only. An admin can read a decision
// but never make or end one.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { isMissingSchemaError } from "@/lib/dbErrors";
import { resolveEngagementAccess } from "@/lib/engagementAccess";
import { notifyTeam } from "@/lib/engagementNotify";
import { takesNotes } from "@/lib/engagementOpen";
import { RISK_MAX_DAYS, RISK_REASON_CHARS, RISK_REASON_MIN, acceptRisk, endRisk, loadRisks } from "@/lib/engagementRisks";
import { HOLDS_SECRET, holdsSecret } from "@/lib/secretText";
import { parseBody } from "@/lib/validate";

const ROUTE = "engagements/[id]/risks";
const dayFromNow = (days: number) => new Date(Date.now() + days * 86_400_000).toISOString().slice(0, 10);
const bodySchema = z.discriminatedUnion("action", [
  z.object({
    action: z.literal("accept"),
    findingId: z.uuid(),
    reason: z.string().trim().min(RISK_REASON_MIN, "say why in a sentence").max(RISK_REASON_CHARS),
    name: z.string().trim().min(1).max(200),
    role: z.string().trim().min(1).max(200),
    reviewOn: z.iso
      .date("choose a date")
      .refine((d) => d > dayFromNow(0), "must be after today")
      .refine((d) => d <= dayFromNow(RISK_MAX_DAYS), "must be within a year"),
    agree: z.literal(true),
  }),
  z.object({ action: z.literal("end"), decisionId: z.uuid() }),
]);

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET" && req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const access = await resolveEngagementAccess(req, res, ROUTE, await authenticateApiRequest(req));
  if (!access) return;
  const { engagement, callerId, isOwner } = access;
  const fail = (error: { code?: string; message: string }, publicMessage: string) =>
    isMissingSchemaError(error) ? res.status(503).json({ error: "Accepting a risk isn't available yet." }) : respondInternalError(res, ROUTE, error, { publicMessage });
  res.setHeader("Cache-Control", "private, no-store");

  const notes = await takesNotes(supabaseAdmin, engagement);
  if (!notes.ok) return fail(notes.error, "Could not load the decisions");
  if (req.method === "GET") {
    const loaded = await loadRisks(supabaseAdmin, engagement);
    return loaded.ok ? res.status(200).json({ findings: loaded.data, canDecide: isOwner && notes.data }) : fail(loaded.error, "Could not load the decisions");
  }

  if (!isOwner) return res.status(403).json({ error: "Only the customer can decide this." });
  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;
  const audit = (action: string, metadata: Record<string, unknown>) => logAuditEvent(supabaseAdmin, { actorId: callerId, ownerId: engagement.owner, action, resourceType: "engagement", resourceId: engagement.id, metadata });

  // Ending one is always possible: it only puts the finding back.
  if (body.action === "end") {
    const r = await endRisk(supabaseAdmin, engagement, body.decisionId);
    if (!r.ok) return fail(r.error, "Could not end the decision");
    if (r.data) return res.status(409).json({ error: r.data.refused });
    await audit("engagement_risk.ended", {});
    return res.status(200).json({ ok: true });
  }

  if (!notes.data) return res.status(409).json({ error: "Decisions for this engagement can't be recorded here any more. Please email us instead." });
  if (holdsSecret(body.reason, body.name, body.role)) return res.status(400).json({ error: HOLDS_SECRET });
  const r = await acceptRisk(supabaseAdmin, engagement, { findingId: body.findingId, reason: body.reason, name: body.name, role: body.role, reviewOn: body.reviewOn, by: callerId });
  if (!r.ok) return fail(r.error, "Could not save your decision");
  if ("refused" in r.data) return res.status(409).json({ error: r.data.refused });
  await audit("engagement_risk.accepted", { severity: r.data.severity, review_on: body.reviewOn });
  await notifyTeam(engagement.reference, "The customer has accepted a risk instead of fixing it for now");
  return res.status(201).json({ ok: true });
}
