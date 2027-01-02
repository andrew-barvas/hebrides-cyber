// Searches of the public threat list that you want to be emailed about
// (src/lib/threatWatch/threatSearches.ts). Any plan; a logged-in session only.
//   GET                → { searches: [{ id, query, send_to }], channels }, your own, and what you can send them to
//   POST { query }     → 201 { search, onlyClose }. `query` is the search part of a /threats address.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { addSearch, listSearches, MAX_SEARCHES, type AddResult } from "@/lib/threatWatch/threatSearches";
import { sendingChoices } from "@/lib/threatWatch/threatSearchChannels";
import { parseBody } from "@/lib/validate";

const ROUTE = "threat-searches";
const bodySchema = z.object({ query: z.string().max(1000) }).strict();
const REFUSED: Record<Exclude<AddResult["status"], "ok">, [number, string]> = {
  empty: [400, "Search for something or pick a filter first. A date range alone isn't enough."],
  exists: [409, "You already get emails for this search."],
  full: [409, `You can save up to ${MAX_SEARCHES} searches. Remove one first.`],
  off: [503, "The threat list isn't available right now. Try again later."],
};

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET" && req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Unauthorized" });
  if (caller.via !== "session") return res.status(403).json({ error: "Saved searches need a logged-in session, not an API key." });
  try {
    if (req.method === "GET") {
      res.setHeader("Cache-Control", "private, no-store");
      return res.status(200).json({ searches: await listSearches(supabaseAdmin, caller.ownerId), channels: await sendingChoices(supabaseAdmin, caller.ownerId) });
    }
    const body = parseBody(bodySchema, req.body, res);
    if (!body) return;
    const added = await addSearch(supabaseAdmin, caller.ownerId, body.query);
    if (added.status !== "ok") {
      const [status, error] = REFUSED[added.status];
      return res.status(status).json({ error });
    }
    await logAuditEvent(supabaseAdmin, { actorId: caller.ownerId, ownerId: caller.ownerId, action: "threat_search.saved", resourceType: "threat_search", resourceId: added.search.id });
    return res.status(201).json({ search: added.search, onlyClose: added.onlyClose });
  } catch (err) {
    return respondInternalError(res, ROUTE, err as Error, { publicMessage: "Could not load or save your searches. Try again." });
  }
}
