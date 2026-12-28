// /api/findings/views — saved views of the findings list (src/lib/findingViews.ts).
//   GET  → { views }   the caller's own and the team's shared ones
//   POST { name, filters, list, shared?, is_default? } → 201 { view }
//   ?account=<owner id> for a team's
// Anyone on the account can save a view for themselves; sharing one needs the
// owner, a team admin or a developer. Session only, every plan.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { findingViewAccess } from "@/lib/findingViewAccess";
import { createView, findingViewCreateSchema, listViews } from "@/lib/findingViews";
import { respondFailure } from "@/lib/threatWatch/http";
import { parseBody } from "@/lib/validate";

const ROUTE = "findings/views";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET" && req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const access = await findingViewAccess(req, res, ROUTE, await authenticateApiRequest(req));
  if (!access) return;
  if (req.method === "POST") {
    const body = parseBody(findingViewCreateSchema, req.body, res);
    if (!body) return;
    const result = await createView(supabaseAdmin, access, body);
    return result.ok ? res.status(201).json({ view: result.view }) : respondFailure(res, ROUTE, result);
  }
  const result = await listViews(supabaseAdmin, access);
  if (!result.ok) return respondFailure(res, ROUTE, result);
  res.setHeader("Cache-Control", "private, no-store");
  return res.status(200).json({ views: result.views });
}
