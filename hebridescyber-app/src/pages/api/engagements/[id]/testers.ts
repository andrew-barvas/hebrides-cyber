// GET /api/engagements/<id>/testers → { testers }: who is testing, for the
// customer, with only the qualifications we have checked and that are in date
// (src/lib/testers.ts, migration 167). The engagement's owner and admins, session
// only. Admins change it at /api/admin/testers.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { isMissingSchemaError } from "@/lib/dbErrors";
import { resolveEngagementAccess } from "@/lib/engagementAccess";
import { testersForCustomer } from "@/lib/testers";

const ROUTE = "engagements/[id]/testers";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const access = await resolveEngagementAccess(req, res, ROUTE, await authenticateApiRequest(req));
  if (!access) return;
  res.setHeader("Cache-Control", "private, no-store");
  const loaded = await testersForCustomer(supabaseAdmin, access.engagement.id);
  if (loaded.ok) return res.status(200).json({ testers: loaded.data });
  if (isMissingSchemaError(loaded.error)) return res.status(503).json({ error: "This isn't available yet." });
  return respondInternalError(res, ROUTE, loaded.error, { publicMessage: "Could not load who is testing" });
}
