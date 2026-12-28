// POST /api/threats/exposures/bulk — one action on a selection
// (docs/THREAT-WATCH.md §3.8, src/lib/threatWatch/bulk.ts).
//   { action: "assign", ids, assignee }            assignee null to unassign
//   { action: "tag_add" | "tag_remove", ids, tag }
//   { action: "request_risk", ids, reason, until }  each still needs approving
//   { action: "request_not_affected", ids, justification, detail }
//                                                   owner or team admin; each still needs approving
//   { action: "create_ticket", ids }                at most 50, in the account's ticket tracker
//   { action: "recheck", ids }                      at most 25, recheck limits apply
//   ?account=<owner id> for a team's
//   → { results: [{ id, ok, changed | error }], changed, failed }
// At most 100 rows. 200 even when some rows failed: read `results`. Owner,
// team admin or developer, Pro and up, session only.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { bulkSchema, runBulk } from "@/lib/threatWatch/bulk";
import { respondFailure, threatAccountAccess, threatBoardOpen } from "@/lib/threatWatch/http";
import { parseBody } from "@/lib/validate";

const ROUTE = "threats/exposures/bulk";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!threatBoardOpen(req, res, ["POST"])) return;
  const caller = await authenticateApiRequest(req);
  const access = await threatAccountAccess(req, res, ROUTE, caller, "act");
  if (!access) return;
  const action = parseBody(bulkSchema, req.body, res);
  if (!action) return;
  const result = await runBulk(supabaseAdmin, { ownerId: access.ownerId, actorId: access.callerId, role: access.role, action });
  if (!result.ok) return respondFailure(res, ROUTE, result);
  return res.status(200).json({ results: result.results, changed: result.changed, failed: result.failed });
}
