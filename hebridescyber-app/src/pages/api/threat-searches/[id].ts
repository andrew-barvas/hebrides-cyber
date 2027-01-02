// One of your saved searches of the public threat list. Someone else's answers 404.
//   PATCH { send_to }  → where new threats for it go (threatSearchChannels.ts)
//   DELETE             → stops it
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { isUuid } from "@/lib/exploitabilityApi";
import { setSearchDestination } from "@/lib/threatWatch/threatSearchChannels";
import { removeSearch } from "@/lib/threatWatch/threatSearches";
import { DESTINATION_NAMES, SEARCH_DESTINATIONS } from "@/lib/threatWatch/threatSearchText";
import { parseBody } from "@/lib/validate";

const bodySchema = z.object({ send_to: z.enum(SEARCH_DESTINATIONS) }).strict();

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "DELETE" && req.method !== "PATCH") {
    res.setHeader("Allow", "PATCH, DELETE");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Unauthorized" });
  if (caller.via !== "session") return res.status(403).json({ error: "Saved searches need a logged-in session, not an API key." });
  const id = req.query.id;
  if (req.method === "PATCH") {
    const body = parseBody(bodySchema, req.body, res);
    if (!body) return;
    if (!isUuid(id)) return res.status(404).json({ error: "Saved search not found" });
    try {
      const set = await setSearchDestination(supabaseAdmin, caller.ownerId, id, body.send_to);
      if (set === "missing") return res.status(404).json({ error: "Saved search not found" });
      if (set === "plan") return res.status(403).json({ error: "Sending new threats to a channel is on the Pro plan and above.", code: "plan_required" });
      if (set === "not_connected")
        return res.status(409).json({ error: body.send_to === "webhooks" ? 'Add a webhook that gets "New threats for your saved searches" first, under Integrations.' : `Connect ${DESTINATION_NAMES[body.send_to]} first, under Integrations.` });
    } catch (err) {
      return respondInternalError(res, "threat-searches/[id]", err as Error, { publicMessage: "Could not change that search. Try again." });
    }
    await logAuditEvent(supabaseAdmin, { actorId: caller.ownerId, ownerId: caller.ownerId, action: "threat_search.sent_to", resourceType: "threat_search", resourceId: id, metadata: { send_to: body.send_to } });
    return res.status(200).json({ search: { id, send_to: body.send_to } });
  }
  try {
    if (!isUuid(id) || !(await removeSearch(supabaseAdmin, caller.ownerId, id))) return res.status(404).json({ error: "Saved search not found" });
  } catch (err) {
    return respondInternalError(res, "threat-searches/[id]", err as Error, { publicMessage: "Could not remove that search. Try again." });
  }
  await logAuditEvent(supabaseAdmin, { actorId: caller.ownerId, ownerId: caller.ownerId, action: "threat_search.removed", resourceType: "threat_search", resourceId: id as string });
  return res.status(200).json({ ok: true });
}
