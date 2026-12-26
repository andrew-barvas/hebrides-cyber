// POST /api/threats/exposures/[id]/ticket — a ticket for one exposure in the
// account's ticket tracker (Jira, Linear, GitHub or ServiceNow), E-80 phase 7b
// (docs/THREAT-WATCH.md §3.8, src/lib/threatWatch/threatTickets.ts).
//   → 201 { created: true, issueKey, issueUrl } a new ticket
//   → 200 { created: false, issueKey, issueUrl } one is already open for it
// Owner, team admin or developer, Pro and up, session only. 409 with no
// tracker connected or nothing open to fix; 502 when the tracker can't be
// reached or refuses. The ticket closes by itself when a check confirms the
// fix, if automatic closing is on; resolving it in the tracker asks for a
// recheck and never marks anything fixed.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondFailure, threatBoardOpen, threatExposureAccess } from "@/lib/threatWatch/http";
import { createThreatTicket } from "@/lib/threatWatch/threatTickets";

const ROUTE = "threats/exposures/[id]/ticket";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!threatBoardOpen(req, res, ["POST"])) return;
  const caller = await authenticateApiRequest(req);
  const access = await threatExposureAccess(req, res, ROUTE, caller, "act");
  if (!access) return;
  const result = await createThreatTicket(supabaseAdmin, { ownerId: access.ownerId, actorId: access.callerId, exposureId: access.exposure.id });
  if (!result.ok) return respondFailure(res, ROUTE, result);
  return res.status(result.created ? 201 : 200).json({ created: result.created, issueKey: result.issueKey, issueUrl: result.issueUrl });
}
