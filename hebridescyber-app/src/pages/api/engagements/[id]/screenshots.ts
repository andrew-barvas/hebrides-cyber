// GET /api/engagements/<id>/screenshots?screenshot=<id> — one picture from a
// confirmed finding (migration 160), as a JPEG. The engagement's owner or an
// admin, from a logged-in session. One on a draft or a withdrawn finding answers
// 404, like one that doesn't exist.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { isMissingSchemaError } from "@/lib/dbErrors";
import { resolveEngagementAccess } from "@/lib/engagementAccess";
import { openScreenshot, sendScreenshot } from "@/lib/engagementScreenshots";
import { isUuid } from "@/lib/exploitabilityApi";

const ROUTE = "engagements/[id]/screenshots";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const access = await resolveEngagementAccess(req, res, ROUTE, await authenticateApiRequest(req));
  if (!access) return;
  const id = req.query.screenshot;
  const opened = isUuid(id) ? await openScreenshot(supabaseAdmin, access.engagement.id, id, "customer") : { ok: true as const, data: null };
  if (!opened.ok) {
    if (isMissingSchemaError(opened.error)) return res.status(503).json({ error: "Screenshots aren't available yet." });
    return respondInternalError(res, ROUTE, opened.error, { publicMessage: "The screenshot couldn't be opened. Try again in a minute." });
  }
  if (!opened.data) return res.status(404).json({ error: "That screenshot isn't available." });
  return sendScreenshot(res, opened.data);
}
