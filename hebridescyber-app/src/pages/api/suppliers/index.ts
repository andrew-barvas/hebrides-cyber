// /api/suppliers: the companies an account relies on (src/lib/suppliers/,
// migration 217). Pro plan and above, session only.
//   GET  → { suppliers, enabled }
//   POST { name, service?, reaches?, importance?, contract_terms?, certificates?,
//          notes?, last_reviewed_on?, review_every_months? } → 201 { supplier }
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { isMissingSchemaError } from "@/lib/dbErrors";
import { checkRateLimit } from "@/lib/rateLimit";
import { createSchema, NOT_ENABLED, SUPPLIER_COLUMNS, supplierGate } from "@/lib/suppliers/http";
import { MAX_SUPPLIERS, type Supplier } from "@/lib/suppliers/types";
import { parseBody } from "@/lib/validate";

const ROUTE = "suppliers";
const SAVE_POLICY = { max: 300, windowSeconds: 3600 };

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET" && req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  if (caller.via !== "session") return res.status(403).json({ error: "Suppliers can only be managed from a logged-in session." });
  if (!(await supplierGate(res, ROUTE, caller.ownerId))) return;

  if (req.method === "GET") {
    const { data, error } = await supabaseAdmin.from("suppliers").select(SUPPLIER_COLUMNS).eq("owner", caller.ownerId).order("name").limit(MAX_SUPPLIERS);
    if (error) {
      if (isMissingSchemaError(error)) return res.status(200).json({ suppliers: [], enabled: false });
      return respondInternalError(res, ROUTE, error);
    }
    return res.status(200).json({ suppliers: data ?? [], enabled: true });
  }

  const body = parseBody(createSchema, req.body, res);
  if (!body) return;
  const limit = await checkRateLimit(caller.ownerId, "supplier-save", SAVE_POLICY);
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Too many changes. Try again later.", retryAfterSeconds: limit.retryAfterSeconds });
  }
  const { count, error: countError } = await supabaseAdmin.from("suppliers").select("id", { count: "exact", head: true }).eq("owner", caller.ownerId);
  if (countError) {
    if (isMissingSchemaError(countError)) return res.status(503).json({ error: NOT_ENABLED });
    return respondInternalError(res, ROUTE, countError);
  }
  if ((count ?? 0) >= MAX_SUPPLIERS) return res.status(409).json({ error: `The register holds up to ${MAX_SUPPLIERS} suppliers. Remove one you no longer use first.` });

  const { data, error } = await supabaseAdmin.from("suppliers").insert({ ...body, owner: caller.ownerId }).select(SUPPLIER_COLUMNS).single();
  if (error) return respondInternalError(res, ROUTE, error);
  const supplier = data as unknown as Supplier;
  await logAuditEvent(supabaseAdmin, { actorId: caller.ownerId, ownerId: caller.ownerId, action: "supplier.created", resourceType: "supplier", resourceId: supplier.id, metadata: { supplier: supplier.name } });
  return res.status(201).json({ supplier });
}
