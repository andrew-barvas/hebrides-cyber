// /api/admin/phishing/templates/<id> — review one template (§6.7).
//   GET                         → { template, previewHtml, companyName }
//   PATCH { ...fields }          → { template, newVersion }: a draft changes in
//                                  place; anything else gets a new draft version
//   POST { action: "approve" }   → our engineer's approval or review
//   POST { action: "retire" }
//   POST { action: "test" }      → a preview to the signed-in admin's own
//                                  address only, never counted
// Admins only. Audited: phishing_template.updated / .approved / .retired /
// .test_sent.
import type { NextApiRequest, NextApiResponse } from "next";
import { requireAdmin, supabaseAdmin } from "@/lib/adminAuth";
import { logAuditEvent } from "@/lib/audit";
import { readPhishingConfig } from "@/lib/phishing/config";
import { templateActionSchema, templateFieldsSchema, toTemplateFields, UUID_RE } from "@/lib/phishing/http";
import { approveTemplate, companyNameOf, loadTemplate, retireTemplate, sendTemplateTest, templatePreviewHtml, updateTemplate } from "@/lib/phishing/templateStore";
import { parseBody } from "@/lib/validate";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const adminId = await requireAdmin(req);
  if (!adminId) return res.status(403).json({ error: "Admin access required" });
  const id = String(req.query.id ?? "");
  if (!UUID_RE.test(id)) return res.status(400).json({ error: "Not a template id" });

  let template;
  try {
    template = await loadTemplate(supabaseAdmin, id);
  } catch (err) {
    return res.status(500).json({ error: (err as Error).message });
  }
  if (!template) return res.status(404).json({ error: "Template not found" });
  const config = readPhishingConfig();
  const audit = (action: string, metadata: Record<string, unknown> = {}) =>
    logAuditEvent(supabaseAdmin, { actorId: adminId, ownerId: template.owner, action, resourceType: "phishing_template", resourceId: id, metadata: { owner: template.owner, ...metadata } });

  if (req.method === "GET") {
    const companyName = await companyNameOf(supabaseAdmin, template.owner);
    return res.status(200).json({ template, previewHtml: templatePreviewHtml(template, companyName), companyName });
  }

  if (req.method === "PATCH") {
    const body = parseBody(templateFieldsSchema, req.body, res);
    if (!body) return;
    const saved = await updateTemplate(supabaseAdmin, template, { fields: toTemplateFields(body), actorId: adminId, config });
    if (!saved.ok) return res.status(saved.status).json({ error: saved.error });
    await logAuditEvent(supabaseAdmin, {
      actorId: adminId,
      ownerId: template.owner,
      action: "phishing_template.updated",
      resourceType: "phishing_template",
      resourceId: saved.value.template.id,
      metadata: { owner: template.owner, previous_id: id, new_version: saved.value.newVersion, version: saved.value.template.version },
    });
    return res.status(200).json(saved.value);
  }

  if (req.method === "POST") {
    const body = parseBody(templateActionSchema, req.body, res);
    if (!body) return;
    if (body.action === "approve") {
      const r = await approveTemplate(supabaseAdmin, template, { userId: adminId, isEngineer: true });
      if (!r.ok) return res.status(r.status).json({ error: r.error });
      await audit("phishing_template.approved", { status: r.value.status, sole_approver: r.value.sole_approver, engineer_review: Boolean(r.value.reviewed_by) });
      return res.status(200).json({ template: r.value });
    }
    if (body.action === "retire") {
      const r = await retireTemplate(supabaseAdmin, template, adminId);
      if (!r.ok) return res.status(r.status).json({ error: r.error });
      await audit("phishing_template.retired");
      return res.status(200).json({ template: r.value });
    }
    const { data: me } = await supabaseAdmin.from("users").select("email").eq("id", adminId).maybeSingle();
    const r = await sendTemplateTest(template, { callerEmail: (me as { email?: string | null } | null)?.email ?? null, config, companyName: await companyNameOf(supabaseAdmin, template.owner) });
    if (!r.ok) return res.status(r.status).json({ error: r.error });
    await audit("phishing_template.test_sent", { to_self: true });
    return res.status(200).json({ sentTo: r.value.to });
  }

  res.setHeader("Allow", "GET, PATCH, POST");
  return res.status(405).json({ error: "Method not allowed" });
}
