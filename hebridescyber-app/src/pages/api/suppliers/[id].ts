// /api/suppliers/[id]: one supplier in the register. Pro plan and above, session only.
//   PATCH any of the fields POST /api/suppliers takes → { supplier }. Only what is
//         sent changes; null clears it. Recording a review is a new last_reviewed_on.
//   DELETE → { ok: true }
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { isMissingSchemaError } from "@/lib/dbErrors";
import { changeSchema, NOT_ENABLED, SUPPLIER_COLUMNS, supplierGate } from "@/lib/suppliers/http";
import type { Supplier } from "@/lib/suppliers/types";
import { parseBody } from "@/lib/validate";

const ROUTE = "suppliers/[id]";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "PATCH" && req.method !== "DELETE") {
    res.setHeader("Allow", "PATCH, DELETE");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  if (caller.via !== "session") return res.status(403).json({ error: "Suppliers can only be managed from a logged-in session." });
  const id = z.string().uuid().safeParse(req.query.id);
  if (!id.success) return res.status(400).json({ error: "id must be a supplier id" });
  if (!(await supplierGate(res, ROUTE, caller.ownerId))) return;

  const removing = req.method === "DELETE";
  const body = removing ? null : parseBody(changeSchema, req.body, res);
  if (!removing && !body) return;
  const table = supabaseAdmin.from("suppliers");
  const change = body ? table.update({ ...body, updated_at: new Date().toISOString() }) : table.delete();
  const { data, error } = await change.eq("id", id.data).eq("owner", caller.ownerId).select(SUPPLIER_COLUMNS).maybeSingle();
  if (error) {
    if (isMissingSchemaError(error)) return res.status(503).json({ error: NOT_ENABLED });
    return respondInternalError(res, ROUTE, error);
  }
  if (!data) return res.status(404).json({ error: "Supplier not found" });
  const supplier = data as unknown as Supplier;
  await logAuditEvent(supabaseAdmin, {
    actorId: caller.ownerId,
    ownerId: caller.ownerId,
    action: removing ? "supplier.deleted" : body?.last_reviewed_on ? "supplier.reviewed" : "supplier.updated",
    resourceType: "supplier",
    resourceId: id.data,
    metadata: { supplier: supplier.name, ...(body ? { fields: Object.keys(body) } : {}), ...(body?.last_reviewed_on ? { reviewed_on: body.last_reviewed_on } : {}) },
  });
  return res.status(200).json(removing ? { ok: true } : { supplier });
}
