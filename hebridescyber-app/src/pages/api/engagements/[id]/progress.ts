// GET /api/engagements/{id}/progress — what the customer may see of the test so
// far (migration 110): the coverage checklist, findings the analyst has
// confirmed, the log entries shared for the defence check, and its result.
// Drafts and unshared entries are never included, for an admin either: this is
// the customer's view. The owner or an admin, session only. Reads only.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { isMissingSchemaError } from "@/lib/dbErrors";
import { resolveEngagementAccess } from "@/lib/engagementAccess";
import { loadCustomerProgress } from "@/lib/engagementProgress";

const ROUTE = "engagements/[id]/progress";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const access = await resolveEngagementAccess(req, res, ROUTE, await authenticateApiRequest(req));
  if (!access) return;
  const loaded = await loadCustomerProgress(supabaseAdmin, access.engagement.id);
  if (!loaded.ok) {
    if (isMissingSchemaError(loaded.error)) return res.status(503).json({ error: "Engagement progress isn't available yet." });
    return respondInternalError(res, ROUTE, loaded.error, { publicMessage: "Could not load the engagement's progress" });
  }
  res.setHeader("Cache-Control", "private, no-store");
  return res.status(200).json(loaded.data);
}
