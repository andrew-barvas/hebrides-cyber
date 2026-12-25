// GET /api/engagements/<id>/comparison → { comparison }: what changed since the
// test this one repeats (src/lib/engagementComparison.ts), or null when there
// is nothing to compare yet. The engagement's owner and admins, session only.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { resolveEngagementAccess } from "@/lib/engagementAccess";
import { loadComparison } from "@/lib/engagementComparison";

const ROUTE = "engagements/[id]/comparison";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const access = await resolveEngagementAccess(req, res, ROUTE, await authenticateApiRequest(req));
  if (!access) return;
  const loaded = await loadComparison(supabaseAdmin, access.engagement);
  if (!loaded.ok) return respondInternalError(res, ROUTE, loaded.error, { publicMessage: "Could not compare this with the last test" });
  res.setHeader("Cache-Control", "private, no-store");
  return res.status(200).json({ comparison: loaded.data });
}
