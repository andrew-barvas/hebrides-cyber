// GET /api/v1/engagements/{id}: one of the account's own penetration tests, with
// its scope, coverage by area and retests. Someone else's is a 404, like one that
// doesn't exist, for staff and team members too. Needs engagements:read. Not
// launched (docs/EXPLOIT-API.md).
import type { NextApiRequest, NextApiResponse } from "next";
import { requireApiScope, supabaseAdmin } from "@/lib/apiAuth";
import { loadApiEngagement } from "@/lib/engagementApi";
import { engagementApiAllowed, engagementReadFailed } from "@/lib/engagementApiRoute";
import { isUuid } from "@/lib/exploitabilityApi";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await requireApiScope(req, res, "engagements:read");
  if (!caller || !(await engagementApiAllowed(res, caller.ownerId))) return;
  const { id } = req.query;
  if (!isUuid(id)) return res.status(404).json({ error: "Engagement not found." });

  const loaded = await loadApiEngagement(supabaseAdmin, caller.ownerId, id);
  if (!loaded.ok) return engagementReadFailed(res, "v1/engagements/[id]", loaded.error);
  if (!loaded.data) return res.status(404).json({ error: "Engagement not found." });
  return res.status(200).json({ engagement: loaded.data });
}
