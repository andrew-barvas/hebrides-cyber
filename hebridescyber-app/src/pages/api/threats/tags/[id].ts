// DELETE /api/threats/tags/[id] — delete a tag, and take it off every asset
// (docs/THREAT-WATCH.md §3.8, src/lib/assetRegister/tags.ts).
//   ?account=<owner id> for a team's
// The account owner and team admins. Session only, Pro and up.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { deleteTag } from "@/lib/assetRegister/tags";
import { UUID_RE } from "@/lib/threatWatch/apiV1";
import { respondFailure, threatAccountAccess, threatBoardOpen } from "@/lib/threatWatch/http";

const ROUTE = "threats/tags/[id]";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!threatBoardOpen(req, res, ["DELETE"])) return;
  const caller = await authenticateApiRequest(req);
  const access = await threatAccountAccess(req, res, ROUTE, caller, "act");
  if (!access) return;
  const id = typeof req.query.id === "string" ? req.query.id : "";
  if (!UUID_RE.test(id)) return res.status(404).json({ error: "Tag not found" });
  const result = await deleteTag(supabaseAdmin, { ownerId: access.ownerId, actorId: access.callerId, role: access.role, tagId: id });
  return result.ok ? res.status(200).json({ ok: true }) : respondFailure(res, ROUTE, result);
}
