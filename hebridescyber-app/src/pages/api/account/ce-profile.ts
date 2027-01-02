// GET/PUT /api/account/ce-profile — the cloud services behind the Cyber
// Essentials page, each with whether MFA is on, and the date the certificate
// the customer holds runs out (ce_profiles, migration 213). PUT saves whichever
// of the two it is sent and leaves the other alone. Not plan-gated, like
// /api/account/ce-assessment.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { cloudServicesSchema } from "@/lib/ceCloudServices";
import { loadCeProfile } from "@/lib/ceProfile";
import { isMissingSchemaError } from "@/lib/dbErrors";
import { parseBody } from "@/lib/validate";

const ROUTE = "account/ce-profile";

const putSchema = z
  .object({ cloudServices: cloudServicesSchema.optional(), certificateExpiresOn: z.iso.date().nullable().optional() })
  .refine((b) => b.cloudServices !== undefined || b.certificateExpiresOn !== undefined, { message: "Send cloudServices or certificateExpiresOn." });

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET" && req.method !== "PUT") {
    res.setHeader("Allow", "GET, PUT");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Unauthorized" });
  const owner = caller.ownerId;

  if (req.method === "GET") {
    const read = await loadCeProfile(supabaseAdmin, owner);
    if (!read.ok) return respondInternalError(res, ROUTE, read.error, { publicMessage: "Could not load your cloud services" });
    return res.status(200).json({ available: read.available, ...read.profile });
  }

  const body = parseBody(putSchema, req.body, res);
  if (!body) return;
  const { error } = await supabaseAdmin.from("ce_profiles").upsert(
    {
      owner,
      ...(body.cloudServices !== undefined ? { cloud_services: body.cloudServices } : {}),
      ...(body.certificateExpiresOn !== undefined ? { certificate_expires_on: body.certificateExpiresOn, renewal_notice: null } : {}),
      updated_at: new Date().toISOString(),
    },
    { onConflict: "owner" },
  );
  if (error) {
    if (isMissingSchemaError(error)) return res.status(503).json({ error: "This isn't enabled on this server yet (database migration 213 pending)." });
    return respondInternalError(res, ROUTE, error, { publicMessage: "Could not save" });
  }
  await logAuditEvent(supabaseAdmin, {
    actorId: owner,
    ownerId: owner,
    action: "ce_profile.saved",
    resourceType: "ce_profile",
    resourceId: owner,
    metadata: { ...(body.cloudServices ? { services: body.cloudServices.length } : {}), ...(body.certificateExpiresOn !== undefined ? { expires_on: body.certificateExpiresOn } : {}) },
  });
  return res.status(200).json({ saved: true });
}
