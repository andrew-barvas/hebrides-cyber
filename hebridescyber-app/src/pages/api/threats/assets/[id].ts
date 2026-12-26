// PATCH /api/threats/assets/[id] { criticality?, environment? } → { changed }
// How much an asset Threat Watch watches matters, and where it runs
// (docs/THREAT-WATCH.md §3.8, src/lib/threatWatch/assetContext.ts). Saved on
// the asset register, so the monitored-sites card and "fix this first" show
// the same answer.
//   ?account=<owner id> for a team's
// The account owner and team admins; a device's, the account owner only.
// Session only, Pro and up.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { UUID_RE } from "@/lib/threatWatch/apiV1";
import { contextEditSchema, editContext } from "@/lib/threatWatch/assetContext";
import { respondFailure, threatAccountAccess, threatBoardOpen } from "@/lib/threatWatch/http";
import { parseBody } from "@/lib/validate";

const ROUTE = "threats/assets/[id]";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!threatBoardOpen(req, res, ["PATCH"])) return;
  const caller = await authenticateApiRequest(req);
  const access = await threatAccountAccess(req, res, ROUTE, caller, "act");
  if (!access) return;
  const id = typeof req.query.id === "string" ? req.query.id : "";
  if (!UUID_RE.test(id)) return res.status(404).json({ error: "Asset not found" });
  const edit = parseBody(contextEditSchema, req.body, res);
  if (!edit) return;
  const result = await editContext(supabaseAdmin, { ownerId: access.ownerId, actorId: access.callerId, role: access.role, assetId: id, edit });
  return result.ok ? res.status(200).json({ changed: result.changed }) : respondFailure(res, ROUTE, result);
}
