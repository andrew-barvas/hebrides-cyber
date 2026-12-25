// /api/awareness/rules — the account owner's training rules (design §6.8).
//   POST   { ...rule } → 201 { rule }
//   PATCH  { id, ...rule } → { rule }
//   DELETE { id } → { id }
// Required training needs a due date and a named compliance contact
// (trainingRules.ts ruleProblems). Rules apply when a campaign finishes.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { awarenessCaller } from "@/lib/phishing/awarenessHttp";
import { createRule, deleteRule, updateRule, type RuleInput } from "@/lib/phishing/trainingAdmin";
import type { StoreResult } from "@/lib/phishing/templateStore";
import { parseBody } from "@/lib/validate";

const ROUTE = "awareness/rules";

const ruleSchema = z.object({
  trigger: z.string().max(20),
  course_id: z.string().max(64),
  required: z.boolean(),
  due_days: z.number().int().nullable(),
  reminder_days: z.array(z.number().int()).max(5),
  skip_if_reported: z.boolean().default(true),
  escalate_to_name: z.string().trim().max(120).nullable().optional().transform((v) => v || null),
  escalate_to_email: z.string().trim().max(254).nullable().optional().transform((v) => v || null),
  enabled: z.boolean().default(true),
});
const idSchema = z.object({ id: z.string().uuid() });

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!["POST", "PATCH", "DELETE"].includes(req.method ?? "")) {
    res.setHeader("Allow", "POST, PATCH, DELETE");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const access = await awarenessCaller(req, res, ROUTE, await authenticateApiRequest(req), "editRules");
  if (!access) return;
  const audit = (action: string, id: string, metadata: Record<string, unknown>) =>
    logAuditEvent(supabaseAdmin, { actorId: access.callerId, ownerId: access.ownerId, action, resourceType: "training_rule", resourceId: id, metadata: { owner: access.ownerId, ...metadata } });
  const fail = (r: StoreResult<unknown> & { ok: false }) => (r.status >= 500 ? respondInternalError(res, ROUTE, { message: r.error }) : res.status(r.status).json({ error: r.error }));

  if (req.method === "DELETE") {
    const body = parseBody(idSchema, req.body, res);
    if (!body) return;
    const r = await deleteRule(supabaseAdmin, access.ownerId, body.id);
    if (!r.ok) return fail(r);
    await audit("training_rule.deleted", body.id, {});
    return res.status(200).json(r.value);
  }

  if (req.method === "PATCH") {
    const body = parseBody(ruleSchema.merge(idSchema), req.body, res);
    if (!body) return;
    const { id, ...rule } = body;
    const r = await updateRule(supabaseAdmin, access.ownerId, id, rule as RuleInput);
    if (!r.ok) return fail(r);
    await audit("training_rule.updated", id, { trigger: r.value.trigger, course_id: r.value.course_id, required: r.value.required, enabled: r.value.enabled });
    return res.status(200).json({ rule: r.value });
  }

  const body = parseBody(ruleSchema, req.body, res);
  if (!body) return;
  const r = await createRule(supabaseAdmin, access.ownerId, body as RuleInput, access.callerId);
  if (!r.ok) return fail(r);
  await audit("training_rule.created", r.value.id, { trigger: r.value.trigger, course_id: r.value.course_id, required: r.value.required });
  return res.status(201).json({ rule: r.value });
}
