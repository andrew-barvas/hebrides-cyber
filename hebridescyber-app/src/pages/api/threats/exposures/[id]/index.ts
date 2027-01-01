// /api/threats/exposures/[id] — the fix tracker for one asset and one threat
// (docs/THREAT-WATCH.md §3.4–§3.6, E-80 phase 5).
//   GET   → { tracker: TrackerView } status, people, timeline, history, risk,
//           checklist and latest recheck (src/lib/threatWatch/tracker.ts).
//           Anyone on the account.
//   PATCH { status?, assignee?, patched_at? } → { tracker }
//           The account owner, a team admin or a developer. A move the state
//           machine refuses is 409.
// Session only; Pro and up on the account that owns the exposure. An exposure
// the caller can't see is 404.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { tellAssignee } from "@/lib/threatWatch/assignedNotice";
import { exposureUpdateSchema, updateExposure } from "@/lib/threatWatch/exposureUpdate";
import { respondFailure, threatBoardOpen, threatExposureAccess } from "@/lib/threatWatch/http";
import { loadTracker } from "@/lib/threatWatch/tracker";
import { parseBody } from "@/lib/validate";

const ROUTE = "threats/exposures/[id]";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!threatBoardOpen(req, res, ["GET", "PATCH"])) return;
  const caller = await authenticateApiRequest(req);
  const access = await threatExposureAccess(req, res, ROUTE, caller, req.method === "PATCH" ? "act" : "view");
  if (!access) return;

  if (req.method === "PATCH") {
    const update = parseBody(exposureUpdateSchema, req.body, res);
    if (!update) return;
    const result = await updateExposure(supabaseAdmin, {
      ownerId: access.ownerId,
      actorId: access.callerId,
      threatId: access.exposure.threatId,
      exposureId: access.exposure.id,
      update,
      source: "dashboard",
    });
    if (!result.ok) return respondFailure(res, ROUTE, result);
    if (result.assignedTo) await tellAssignee(supabaseAdmin, { ownerId: access.ownerId, actorId: access.callerId, assigneeId: result.assignedTo, count: 1 });
  }

  const loaded = await loadTracker(supabaseAdmin, { exposureId: access.exposure.id, ownerId: access.ownerId, callerId: access.callerId, role: access.role, canAct: access.canAct });
  if (!loaded.ok) return respondFailure(res, ROUTE, loaded);
  res.setHeader("Cache-Control", "private, no-store");
  return res.status(200).json({ tracker: loaded.tracker });
}
