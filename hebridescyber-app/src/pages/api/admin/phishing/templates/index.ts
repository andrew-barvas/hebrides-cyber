// /api/admin/phishing/templates — our engineer writes a template (§6.7).
//   POST { customer?: email or id (omit for our library), ...fields }
//        → 201 { template }: saved as a draft with its check results
// Admins only. Audited as phishing_template.created.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { requireAdmin, supabaseAdmin } from "@/lib/adminAuth";
import { logAuditEvent } from "@/lib/audit";
import { resolveLookoutCustomer } from "@/lib/lookoutCustomer";
import { readPhishingConfig } from "@/lib/phishing/config";
import { templateFieldsSchema, toTemplateFields } from "@/lib/phishing/http";
import { createTemplate } from "@/lib/phishing/templateStore";
import { parseBody } from "@/lib/validate";

const schema = templateFieldsSchema.extend({ customer: z.string().trim().max(320).optional().nullable() });

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const adminId = await requireAdmin(req);
  if (!adminId) return res.status(403).json({ error: "Admin access required" });
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const body = parseBody(schema, req.body, res);
  if (!body) return;
  let owner: string | null = null;
  if (body.customer) {
    const found = await resolveLookoutCustomer(supabaseAdmin, body.customer);
    if (!found.ok) return res.status(found.status).json({ error: found.error });
    owner = found.customer.id;
  }
  const saved = await createTemplate(supabaseAdmin, { owner, fields: toTemplateFields(body), actorId: adminId, config: readPhishingConfig() });
  if (!saved.ok) return res.status(saved.status).json({ error: saved.error });
  await logAuditEvent(supabaseAdmin, {
    actorId: adminId,
    ownerId: owner,
    action: "phishing_template.created",
    resourceType: "phishing_template",
    resourceId: saved.value.id,
    metadata: { owner, library: owner === null, passed: saved.value.check_results && "passed" in saved.value.check_results ? saved.value.check_results.passed : false },
  });
  return res.status(201).json({ template: saved.value });
}
