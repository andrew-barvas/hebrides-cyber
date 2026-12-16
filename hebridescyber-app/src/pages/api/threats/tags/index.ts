// POST /api/threats/tags { name } → 201 { tag } — a new tag for the account
// (docs/THREAT-WATCH.md §3.8, src/lib/assetRegister/tags.ts).
//   ?account=<owner id> for a team's
// The account owner and team admins. At most 200 an account. The list comes
// with GET /api/threats/exposures/options. Session only, Pro and up.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { createTag, tagNameSchema } from "@/lib/assetRegister/tags";
import { respondFailure, threatAccountAccess, threatBoardOpen } from "@/lib/threatWatch/http";
import { parseBody } from "@/lib/validate";

const ROUTE = "threats/tags";
const bodySchema = z.object({ name: tagNameSchema }).strict();

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!threatBoardOpen(req, res, ["POST"])) return;
  const caller = await authenticateApiRequest(req);
  const access = await threatAccountAccess(req, res, ROUTE, caller, "act");
  if (!access) return;
  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;
  const result = await createTag(supabaseAdmin, { ownerId: access.ownerId, actorId: access.callerId, role: access.role, name: body.name });
  return result.ok ? res.status(201).json({ tag: result.tag }) : respondFailure(res, ROUTE, result);
}
