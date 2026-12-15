// POST /api/threats/exposures/[id]/recheck — "Check it's fixed"
// (docs/THREAT-WATCH.md §5.5, src/lib/threatWatch/recheck.ts): queue one
// non-intrusive scan of the asset's site, using only the allowlisted version
// checks (safeChecks.ts). → 202 { recheck, message }
// Owner, team admin or developer. One per asset per hour and ten per account
// per hour (429). 409 for a device or office kit, an unverified domain, or a
// check already under way; 503 while the safe_checks switch is off. The result
// shows on GET /api/threats/exposures/[id].
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondFailure, threatBoardOpen, threatExposureAccess } from "@/lib/threatWatch/http";
import { requestRecheck } from "@/lib/threatWatch/recheck";

const ROUTE = "threats/exposures/[id]/recheck";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!threatBoardOpen(req, res, ["POST"])) return;
  const caller = await authenticateApiRequest(req);
  const access = await threatExposureAccess(req, res, ROUTE, caller, "act");
  if (!access) return;
  const result = await requestRecheck(supabaseAdmin, { ownerId: access.ownerId, actorId: access.callerId, exposureId: access.exposure.id });
  if (!result.ok) return respondFailure(res, ROUTE, result);
  return res.status(202).json({ recheck: result.recheck, message: result.message });
}
