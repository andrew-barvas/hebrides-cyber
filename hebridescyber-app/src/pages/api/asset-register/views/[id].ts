// /api/asset-register/views/[id] — change or delete one saved view of the
// asset register (src/lib/assetRegister/views.ts).
//   PATCH { name?, shared?, is_default?, filters?, columns? } → { view }
//   DELETE → { ok }
//   ?account=<owner id> for a team's
// The person who made it; for a shared one, the account owner and team admins
// too. Someone else's personal view is 404. Session only.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { registerViewAccess } from "@/lib/assetRegister/viewAccess";
import { deleteView, registerViewUpdateSchema, updateView } from "@/lib/assetRegister/views";
import { UUID_RE } from "@/lib/threatWatch/apiV1";
import { respondFailure } from "@/lib/threatWatch/http";
import { parseBody } from "@/lib/validate";

const ROUTE = "asset-register/views/[id]";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "PATCH" && req.method !== "DELETE") {
    res.setHeader("Allow", "PATCH, DELETE");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const access = await registerViewAccess(req, res, ROUTE, await authenticateApiRequest(req), req.query.account);
  if (!access) return;
  const id = typeof req.query.id === "string" ? req.query.id : "";
  if (!UUID_RE.test(id)) return res.status(404).json({ error: "View not found" });
  if (req.method === "PATCH") {
    const body = parseBody(registerViewUpdateSchema, req.body, res);
    if (!body) return;
    const result = await updateView(supabaseAdmin, access, id, body);
    return result.ok ? res.status(200).json({ view: result.view }) : respondFailure(res, ROUTE, result);
  }
  const result = await deleteView(supabaseAdmin, access, id);
  return result.ok ? res.status(200).json({ ok: true }) : respondFailure(res, ROUTE, result);
}
