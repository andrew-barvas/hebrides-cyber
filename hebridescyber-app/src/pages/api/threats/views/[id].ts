// /api/threats/views/[id] — change or delete one saved view
// (docs/THREAT-WATCH.md §3.8, src/lib/threatWatch/views.ts).
//   PATCH { name?, shared?, is_default?, filters?, sort?, group?, columns? } → { view }
//   DELETE → { ok }
//   ?account=<owner id> for a team's
// The person who made it; for a shared one, the account owner and team admins
// too. Someone else's personal view is 404. Session only, Pro and up.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { UUID_RE } from "@/lib/threatWatch/apiV1";
import { respondFailure, threatAccountAccess, threatBoardOpen } from "@/lib/threatWatch/http";
import { deleteView, updateView, viewUpdateSchema } from "@/lib/threatWatch/views";
import { parseBody } from "@/lib/validate";

const ROUTE = "threats/views/[id]";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!threatBoardOpen(req, res, ["PATCH", "DELETE"])) return;
  const caller = await authenticateApiRequest(req);
  const access = await threatAccountAccess(req, res, ROUTE, caller, "view");
  if (!access) return;
  const id = typeof req.query.id === "string" ? req.query.id : "";
  if (!UUID_RE.test(id)) return res.status(404).json({ error: "View not found" });
  if (req.method === "PATCH") {
    const body = parseBody(viewUpdateSchema, req.body, res);
    if (!body) return;
    const result = await updateView(supabaseAdmin, access, id, body);
    return result.ok ? res.status(200).json({ view: result.view }) : respondFailure(res, ROUTE, result);
  }
  const result = await deleteView(supabaseAdmin, access, id);
  return result.ok ? res.status(200).json({ ok: true }) : respondFailure(res, ROUTE, result);
}
