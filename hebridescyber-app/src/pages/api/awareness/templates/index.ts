// /api/awareness/templates — a customer writes their own practice email
// (design §6.7). The account owner or a team admin; every save runs the same
// checks as ours. Approval is two-person (approval.ts), and in this phase our
// engineer reviews it too before it can be used.
//   POST { ...fields } → 201 { template }
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { logAuditEvent } from "@/lib/audit";
import { checkRateLimit } from "@/lib/rateLimit";
import { awarenessCaller } from "@/lib/phishing/awarenessHttp";
import { readPhishingConfig } from "@/lib/phishing/config";
import { templateFieldsSchema, toTemplateFields } from "@/lib/phishing/http";
import { createTemplate } from "@/lib/phishing/templateStore";
import { respondInternalError } from "@/lib/apiError";
import { parseBody } from "@/lib/validate";

const ROUTE = "awareness/templates";
const MAX_TEMPLATES = 100;
const SAVE_POLICY = { max: 120, windowSeconds: 3600 };

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const access = await awarenessCaller(req, res, ROUTE, await authenticateApiRequest(req), "manageTemplates");
  if (!access) return;
  const body = parseBody(templateFieldsSchema, req.body, res);
  if (!body) return;
  const limit = await checkRateLimit(access.callerId, "awareness-template-save", SAVE_POLICY);
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Too many saves. Try again later.", retryAfterSeconds: limit.retryAfterSeconds });
  }
  const { count, error } = await supabaseAdmin.from("phishing_templates").select("id", { count: "exact", head: true }).eq("owner", access.ownerId);
  if (error) return respondInternalError(res, ROUTE, error);
  if ((count ?? 0) >= MAX_TEMPLATES) return res.status(400).json({ error: `Keep to ${MAX_TEMPLATES} templates or fewer. Retired ones count; ask us to clear them out.` });
  const saved = await createTemplate(supabaseAdmin, { owner: access.ownerId, fields: toTemplateFields(body), actorId: access.callerId, config: readPhishingConfig() });
  if (!saved.ok) {
    if (saved.status >= 500) return respondInternalError(res, ROUTE, { message: saved.error });
    return res.status(saved.status).json({ error: saved.error });
  }
  await logAuditEvent(supabaseAdmin, {
    actorId: access.callerId,
    ownerId: access.ownerId,
    action: "phishing_template.created",
    resourceType: "phishing_template",
    resourceId: saved.value.id,
    metadata: { owner: access.ownerId, by_customer: true, passed: "passed" in saved.value.check_results ? saved.value.check_results.passed : false },
  });
  return res.status(201).json({ template: saved.value });
}
