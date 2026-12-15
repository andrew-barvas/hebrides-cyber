// GET /api/v1/threats — published Threat Watch threats, with the caller's
// per-threat counts (docs/THREAT-WATCH.md §7.2, docs/API.md).
//   ?status=affects_me   only threats with an Exposed or Possibly exposed asset
//   ?limit=1..100&cursor= cursor-paginated; affecting threats first, then newest
// Scope threats:read (403 insufficient_scope), Agency and Lookout Assured.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiScope, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { apiThreatSummary, decodeOffset, encodeOffset, readLimit, threatsApiGate, threatsApiOpen } from "@/lib/threatWatch/apiV1";
import { affectsYou, loadBoard } from "@/lib/threatWatch/board";

const ROUTE = "v1/threats";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!threatsApiOpen(req, res, ["GET"])) return;
  const caller = await threatsApiGate(res, ROUTE, await authenticateApiScope(req, "threats:read"));
  if (!caller) return;

  const status = req.query.status;
  if (status !== undefined && status !== "affects_me") return res.status(400).json({ error: "status must be affects_me" });
  const limit = readLimit(req.query.limit);
  if (limit === null) return res.status(400).json({ error: "limit must be a number from 1 to 100" });
  const offset = typeof req.query.cursor === "string" && req.query.cursor ? decodeOffset(req.query.cursor) : 0;
  if (offset === null) return res.status(400).json({ error: "That cursor isn't valid." });

  const board = await loadBoard(supabaseAdmin, caller.ownerId);
  if (!board.ok) {
    if (board.status === 503) return res.status(503).json({ error: "Threat Watch isn't available yet." });
    return respondInternalError(res, ROUTE, { message: board.error });
  }
  const all = status === "affects_me" ? board.threats.filter(affectsYou) : board.threats;
  const page = all.slice(offset, offset + limit);
  const next = offset + limit < all.length ? encodeOffset(offset + limit) : null;
  return res.status(200).json({ threats: page.map(apiThreatSummary), next_cursor: next });
}
