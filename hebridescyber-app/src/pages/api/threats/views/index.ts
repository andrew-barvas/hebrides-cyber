// /api/threats/views — saved views of the exposures list
// (docs/THREAT-WATCH.md §3.8, src/lib/threatWatch/views.ts).
//   GET  → { views }   the caller's own and the team's shared ones
//   POST { name, filters, sort, group, columns, shared?, is_default? } → 201 { view }
//   ?account=<owner id> for a team's
// Anyone on the account can save a view for themselves; sharing one needs the
// owner, a team admin or a developer. Session only, Pro and up.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondFailure, threatAccountAccess, threatBoardOpen } from "@/lib/threatWatch/http";
import { createView, listViews, viewCreateSchema } from "@/lib/threatWatch/views";
import { parseBody } from "@/lib/validate";

const ROUTE = "threats/views";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!threatBoardOpen(req, res, ["GET", "POST"])) return;
  const caller = await authenticateApiRequest(req);
  const access = await threatAccountAccess(req, res, ROUTE, caller, "view");
  if (!access) return;
  if (req.method === "POST") {
    const body = parseBody(viewCreateSchema, req.body, res);
    if (!body) return;
    const result = await createView(supabaseAdmin, access, body);
    return result.ok ? res.status(201).json({ view: result.view }) : respondFailure(res, ROUTE, result);
  }
  const result = await listViews(supabaseAdmin, access);
  if (!result.ok) return respondFailure(res, ROUTE, result);
  res.setHeader("Cache-Control", "private, no-store");
  return res.status(200).json({ views: result.views });
}
