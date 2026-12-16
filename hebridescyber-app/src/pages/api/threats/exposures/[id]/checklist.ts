// PUT /api/threats/exposures/[id]/checklist { position, done } — tick or untick
// one "after you patch" step for one asset (docs/THREAT-WATCH.md §3.5).
//   → { checklist }. Owner, team admin or developer; who and when are recorded
//   and audited. 409 when this asset has no checklist (it was never Exposed).
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { setChecklistItem } from "@/lib/threatWatch/checklist";
import { respondFailure, threatBoardOpen, threatExposureAccess } from "@/lib/threatWatch/http";
import { loadTracker } from "@/lib/threatWatch/tracker";
import { parseBody } from "@/lib/validate";

const ROUTE = "threats/exposures/[id]/checklist";
const bodySchema = z.object({ position: z.number().int().min(0).max(99), done: z.boolean() }).strict();

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!threatBoardOpen(req, res, ["PUT"])) return;
  const caller = await authenticateApiRequest(req);
  const access = await threatExposureAccess(req, res, ROUTE, caller, "act");
  if (!access) return;
  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;

  const load = () => loadTracker(supabaseAdmin, { exposureId: access.exposure.id, ownerId: access.ownerId, callerId: access.callerId, role: access.role, canAct: access.canAct });
  const before = await load();
  if (!before.ok) return respondFailure(res, ROUTE, before);
  if (!before.tracker.checklist) return respondFailure(res, ROUTE, { status: 409, error: "There's no checklist for this asset.", code: "no_checklist" });
  const result = await setChecklistItem(supabaseAdmin, { ownerId: access.ownerId, actorId: access.callerId, exposureId: access.exposure.id, threatId: access.exposure.threatId, steps: before.steps, position: body.position, done: body.done });
  if (!result.ok) return respondFailure(res, ROUTE, result);
  const after = await load();
  if (!after.ok) return respondFailure(res, ROUTE, after);
  return res.status(200).json({ checklist: after.tracker.checklist });
}
