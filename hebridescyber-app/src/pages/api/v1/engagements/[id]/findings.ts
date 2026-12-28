// GET /api/v1/engagements/{id}/findings: the confirmed findings of one of the
// account's own penetration tests, worst first. Never a draft or a withdrawn one,
// and no evidence: the published report carries that. Needs engagements:read. Not
// launched (docs/EXPLOIT-API.md).
import type { NextApiRequest, NextApiResponse } from "next";
import { requireApiScope, supabaseAdmin } from "@/lib/apiAuth";
import { loadApiFindings } from "@/lib/engagementApi";
import { engagementApiAllowed, engagementReadFailed, pageOf, readPage } from "@/lib/engagementApiRoute";
import { isUuid } from "@/lib/exploitabilityApi";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await requireApiScope(req, res, "engagements:read");
  if (!caller || !(await engagementApiAllowed(res, caller.ownerId))) return;
  const page = readPage(req, res);
  if (!page) return;
  const { id } = req.query;
  if (!isUuid(id)) return res.status(404).json({ error: "Engagement not found." });

  const loaded = await loadApiFindings(supabaseAdmin, caller.ownerId, id);
  if (!loaded.ok) return engagementReadFailed(res, "v1/engagements/[id]/findings", loaded.error);
  if (!loaded.data) return res.status(404).json({ error: "Engagement not found." });
  const { rows, next_cursor } = pageOf(loaded.data, page);
  return res.status(200).json({ findings: rows, next_cursor });
}
