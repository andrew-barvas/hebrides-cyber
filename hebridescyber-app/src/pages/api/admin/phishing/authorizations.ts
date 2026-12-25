// /api/admin/phishing/authorizations — record or revoke a customer's written
// authorisation (design §3.3).
//   POST { customer, authorisedByName, authorisedByEmail, domains[], scope,
//          windowStart, windowEnd, signedAt, expiresAt, notes? } → 201 { authorization }
//   POST { action: "revoke", id, reason }                       → { authorization }
//        (also cancels every unfinished campaign under it)
// Admins only. Audited: phishing_authorization.recorded / .revoked.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { requireAdmin, supabaseAdmin } from "@/lib/adminAuth";
import { logAuditEvent } from "@/lib/audit";
import { resolveLookoutCustomer } from "@/lib/lookoutCustomer";
import { AUTHORIZATION_COLUMNS, createAuthorization, revokeAuthorization, type AuthorizationRow } from "@/lib/phishing/campaignStore";
import { authorizationSchema } from "@/lib/phishing/http";
import { parseBody } from "@/lib/validate";

const revokeSchema = z.object({ action: z.literal("revoke"), id: z.string().uuid(), reason: z.string().trim().min(3).max(500) });
const createSchema = authorizationSchema.extend({ customer: z.string().trim().min(3).max(320) });

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const adminId = await requireAdmin(req);
  if (!adminId) return res.status(403).json({ error: "Admin access required" });
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: "Method not allowed" });
  }

  if ((req.body as { action?: unknown } | null)?.action === "revoke") {
    const body = parseBody(revokeSchema, req.body, res);
    if (!body) return;
    const { data, error } = await supabaseAdmin.from("phishing_authorizations").select(AUTHORIZATION_COLUMNS).eq("id", body.id).maybeSingle();
    if (error) return res.status(500).json({ error: error.message });
    if (!data) return res.status(404).json({ error: "Authorisation not found" });
    const r = await revokeAuthorization(supabaseAdmin, data as AuthorizationRow, body.reason);
    if (!r.ok) return res.status(r.status).json({ error: r.error });
    await logAuditEvent(supabaseAdmin, { actorId: adminId, ownerId: r.value.owner, action: "phishing_authorization.revoked", resourceType: "phishing_authorization", resourceId: body.id, metadata: { owner: r.value.owner, reason: body.reason } });
    return res.status(200).json({ authorization: r.value });
  }

  const body = parseBody(createSchema, req.body, res);
  if (!body) return;
  const found = await resolveLookoutCustomer(supabaseAdmin, body.customer);
  if (!found.ok) return res.status(found.status).json({ error: found.error });
  const r = await createAuthorization(supabaseAdmin, found.customer.id, body, adminId);
  if (!r.ok) return res.status(r.status).json({ error: r.error });
  await logAuditEvent(supabaseAdmin, {
    actorId: adminId,
    ownerId: r.value.owner,
    action: "phishing_authorization.recorded",
    resourceType: "phishing_authorization",
    resourceId: r.value.id,
    metadata: { owner: r.value.owner, domains: r.value.domains, authorised_by: r.value.authorised_by_name, expires_at: r.value.expires_at },
  });
  return res.status(201).json({ authorization: r.value });
}
