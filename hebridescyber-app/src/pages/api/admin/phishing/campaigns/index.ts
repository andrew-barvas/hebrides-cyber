// /api/admin/phishing/campaigns — build a campaign (design §4).
//   POST { customer, authorizationId, templateId, name, windowStart, windowEnd,
//          recipients (CSV: email, first name, last name, department) }
//        → 201 { campaign, recipients, rejected }: a draft. Recipients outside
//          the authorisation's domains are rejected and listed.
// Admins only. Audited as phishing_campaign.created.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { requireAdmin, supabaseAdmin } from "@/lib/adminAuth";
import { logAuditEvent } from "@/lib/audit";
import { resolveLookoutCustomer } from "@/lib/lookoutCustomer";
import { createCampaign } from "@/lib/phishing/campaignStore";
import { readPhishingConfig } from "@/lib/phishing/config";
import { campaignSchema } from "@/lib/phishing/http";
import { parseBody } from "@/lib/validate";

const schema = campaignSchema.extend({ customer: z.string().trim().min(3).max(320) });

export const config = { api: { bodyParser: { sizeLimit: "1mb" } } };

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const adminId = await requireAdmin(req);
  if (!adminId) return res.status(403).json({ error: "Admin access required" });
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const body = parseBody(schema, req.body, res);
  if (!body) return;
  const found = await resolveLookoutCustomer(supabaseAdmin, body.customer);
  if (!found.ok) return res.status(found.status).json({ error: found.error });
  const r = await createCampaign(
    supabaseAdmin,
    { owner: found.customer.id, authorizationId: body.authorizationId, templateId: body.templateId, name: body.name, windowStart: body.windowStart, windowEnd: body.windowEnd, recipientsText: body.recipients, actorId: adminId },
    readPhishingConfig(),
  );
  if (!r.ok) return res.status(r.status).json({ error: r.error });
  await logAuditEvent(supabaseAdmin, {
    actorId: adminId,
    ownerId: found.customer.id,
    action: "phishing_campaign.created",
    resourceType: "phishing_campaign",
    resourceId: r.value.campaign.id,
    metadata: { owner: found.customer.id, template_id: body.templateId, recipients: r.value.recipients, rejected: r.value.rejected.length },
  });
  return res.status(201).json(r.value);
}
