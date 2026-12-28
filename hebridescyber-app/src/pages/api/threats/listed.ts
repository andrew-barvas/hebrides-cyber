// GET /api/threats/listed → { list: OwnedList | null } — entries on the
// automatic list that name something this account runs (docs/THREAT-WATCH.md
// §3.8, src/lib/threatWatch/ownedList.ts). Null while the list is switched off.
//   ?account=<owner id> for a team's
// Session only, Pro and up.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { threatAccountAccess, threatBoardOpen } from "@/lib/threatWatch/http";
import { loadOwned } from "@/lib/threatWatch/ownedList";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!threatBoardOpen(req, res)) return;
  const caller = await authenticateApiRequest(req);
  const access = await threatAccountAccess(req, res, "threats/listed", caller, "view");
  if (!access) return;
  const result = await loadOwned(supabaseAdmin, access.ownerId);
  if (!result.ok) return respondInternalError(res, "threats/listed", { message: result.error }, { publicMessage: "Could not compare the list with your assets. Try again." });
  res.setHeader("Cache-Control", "private, no-store");
  return res.status(200).json({ list: result.value });
}
