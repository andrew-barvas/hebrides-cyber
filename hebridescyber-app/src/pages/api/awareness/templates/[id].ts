// /api/awareness/templates/{id} — one of the customer's own templates.
//   GET   → { template, previewHtml }
//   PATCH { ...fields } → { template, newVersion }  (a draft is edited in place;
//         anything else becomes a new draft version)
//   POST  { action: "approve" | "retire" | "test" }
// "test" sends a preview to the signed-in person's own address only. Approval
// needs a second person on the account (or records that there's only one),
// then our engineer's review (approval.ts).
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { checkRateLimit } from "@/lib/rateLimit";
import { awarenessCaller } from "@/lib/phishing/awarenessHttp";
import { readPhishingConfig } from "@/lib/phishing/config";
import { templateActionSchema, templateFieldsSchema, toTemplateFields, UUID_RE } from "@/lib/phishing/http";
import { approveTemplate, companyNameOf, loadTemplate, retireTemplate, sendTemplateTest, templatePreviewHtml, updateTemplate, type StoreResult } from "@/lib/phishing/templateStore";
import { parseBody } from "@/lib/validate";

const ROUTE = "awareness/templates/[id]";
const TEST_POLICY = { max: 10, windowSeconds: 3600 };

function answer<T>(res: NextApiResponse, r: StoreResult<T>): r is { ok: true; value: T } {
  if (r.ok) return true;
  if (r.status >= 500) respondInternalError(res, ROUTE, { message: r.error });
  else res.status(r.status).json({ error: r.error });
  return false;
}

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!["GET", "PATCH", "POST"].includes(req.method ?? "")) {
    res.setHeader("Allow", "GET, PATCH, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const access = await awarenessCaller(req, res, ROUTE, await authenticateApiRequest(req), "manageTemplates");
  if (!access) return;
  const id = String(req.query.id ?? "");
  if (!UUID_RE.test(id)) return res.status(400).json({ error: "Not a template id" });
  let template;
  try {
    template = await loadTemplate(supabaseAdmin, id);
  } catch (err) {
    return respondInternalError(res, ROUTE, err as { message?: string });
  }
  // Only the account's own templates; our library is managed by us.
  if (!template || template.owner !== access.ownerId) return res.status(404).json({ error: "Template not found" });
  const config = readPhishingConfig();
  const audit = (action: string, resourceId: string, metadata: Record<string, unknown> = {}) =>
    logAuditEvent(supabaseAdmin, { actorId: access.callerId, ownerId: access.ownerId, action, resourceType: "phishing_template", resourceId, metadata: { owner: access.ownerId, by_customer: true, ...metadata } });

  if (req.method === "GET") {
    return res.status(200).json({ template, previewHtml: templatePreviewHtml(template, await companyNameOf(supabaseAdmin, access.ownerId)) });
  }

  if (req.method === "PATCH") {
    const body = parseBody(templateFieldsSchema, req.body, res);
    if (!body) return;
    const saved = await updateTemplate(supabaseAdmin, template, { fields: toTemplateFields(body), actorId: access.callerId, config });
    if (!answer(res, saved)) return;
    await audit("phishing_template.updated", saved.value.template.id, { previous_id: id, new_version: saved.value.newVersion, version: saved.value.template.version });
    return res.status(200).json(saved.value);
  }

  const body = parseBody(templateActionSchema, req.body, res);
  if (!body) return;
  if (body.action === "approve") {
    const r = await approveTemplate(supabaseAdmin, template, { userId: access.callerId, isEngineer: false });
    if (!answer(res, r)) return;
    await audit("phishing_template.approved", id, { status: r.value.status, sole_approver: r.value.sole_approver });
    return res.status(200).json({ template: r.value });
  }
  if (body.action === "retire") {
    const r = await retireTemplate(supabaseAdmin, template, access.callerId);
    if (!answer(res, r)) return;
    await audit("phishing_template.retired", id);
    return res.status(200).json({ template: r.value });
  }
  const limit = await checkRateLimit(access.callerId, "awareness-template-test", TEST_POLICY);
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "That's a lot of test emails. Try again later.", retryAfterSeconds: limit.retryAfterSeconds });
  }
  const r = await sendTemplateTest(template, { callerEmail: access.callerEmail, config, companyName: await companyNameOf(supabaseAdmin, access.ownerId) });
  if (!r.ok) {
    if (r.status === 502) return respondInternalError(res, ROUTE, { message: r.error }, { status: 502, publicMessage: "The test email couldn't be sent. Try again shortly." });
    return res.status(r.status).json({ error: r.error });
  }
  await audit("phishing_template.test_sent", id, { to_self: true });
  return res.status(200).json({ sentTo: r.value.to });
}
