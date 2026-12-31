// /api/asset-register/views — saved views of the asset register
// (src/lib/assetRegister/views.ts).
//   GET  → { views }   the caller's own and the team's shared ones
//   POST { name, filters, columns, shared?, is_default? } → 201 { view }
//   ?account=<owner id> for a team's
// Anyone who can see the register can save a view for themselves; sharing one
// needs the owner, a team admin or a developer. Session only, every paid plan,
// and hidden (404) while ASSET_REGISTER_ENABLED is off.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { registerViewAccess } from "@/lib/assetRegister/viewAccess";
import { createView, listViews, registerViewCreateSchema } from "@/lib/assetRegister/views";
import { respondFailure } from "@/lib/threatWatch/http";
import { parseBody } from "@/lib/validate";

const ROUTE = "asset-register/views";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET" && req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const access = await registerViewAccess(req, res, ROUTE, await authenticateApiRequest(req), req.query.account);
  if (!access) return;
  if (req.method === "POST") {
    const body = parseBody(registerViewCreateSchema, req.body, res);
    if (!body) return;
    const result = await createView(supabaseAdmin, access, body);
    return result.ok ? res.status(201).json({ view: result.view }) : respondFailure(res, ROUTE, result);
  }
  const result = await listViews(supabaseAdmin, access);
  if (!result.ok) return respondFailure(res, ROUTE, result);
  res.setHeader("Cache-Control", "private, no-store");
  return res.status(200).json({ views: result.views });
}
