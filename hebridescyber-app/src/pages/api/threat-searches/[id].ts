// DELETE /api/threat-searches/<id> stops the emails for one of your saved
// searches of the public threat list. Someone else's answers 404.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { isUuid } from "@/lib/exploitabilityApi";
import { removeSearch } from "@/lib/threatWatch/threatSearches";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "DELETE") {
    res.setHeader("Allow", "DELETE");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Unauthorized" });
  if (caller.via !== "session") return res.status(403).json({ error: "Saved searches need a logged-in session, not an API key." });
  const id = req.query.id;
  try {
    if (!isUuid(id) || !(await removeSearch(supabaseAdmin, caller.ownerId, id))) return res.status(404).json({ error: "Saved search not found" });
  } catch (err) {
    return respondInternalError(res, "threat-searches/[id]", err as Error, { publicMessage: "Could not remove that search. Try again." });
  }
  await logAuditEvent(supabaseAdmin, { actorId: caller.ownerId, ownerId: caller.ownerId, action: "threat_search.removed", resourceType: "threat_search", resourceId: id as string });
  return res.status(200).json({ ok: true });
}
