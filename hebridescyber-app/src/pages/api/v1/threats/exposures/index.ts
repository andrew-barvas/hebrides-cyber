// GET /api/v1/threats/exposures — the caller's exposures across every
// published threat (docs/THREAT-WATCH.md §7.2, docs/API.md).
//   ?<filters>  the same names and values as the dashboard's page
//               (src/lib/threatWatch/filters.ts); an unknown one is 400.
//               `status` takes the finding workflow's words (open,
//               in_progress, mitigated, awaiting_validation, accepted_risk,
//               resolved). assignee=me is the account the key belongs to.
//   ?sort=priority|due|first_seen|asset   ?limit=1..100&cursor=
// Scope threats:read, Agency and Lookout Assured. Only the caller's account.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiScope, supabaseAdmin } from "@/lib/apiAuth";
import { apiListedExposure, readLimit, threatsApiGate, threatsApiOpen } from "@/lib/threatWatch/apiV1";
import { loadExposureList } from "@/lib/threatWatch/exposureList";
import { parseExposureQuery } from "@/lib/threatWatch/filters";
import { respondFailure } from "@/lib/threatWatch/http";

const ROUTE = "v1/threats/exposures";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!threatsApiOpen(req, res, ["GET"])) return;
  const caller = await threatsApiGate(res, ROUTE, await authenticateApiScope(req, "threats:read"));
  if (!caller) return;

  const { group, ...rest } = req.query;
  if (group !== undefined) return res.status(400).json({ error: "Unknown filter: group." });
  const query = parseExposureQuery(rest, ["cursor", "limit"]);
  if (!query.ok) return res.status(400).json({ error: query.error });
  const limit = readLimit(req.query.limit);
  if (limit === null) return res.status(400).json({ error: "limit must be a number from 1 to 100" });
  const cursor = typeof req.query.cursor === "string" && req.query.cursor ? req.query.cursor : null;

  const page = await loadExposureList(supabaseAdmin, { ownerId: caller.ownerId, viewerId: caller.ownerId }, { filters: query.filters, sort: query.sort, cursor, limit });
  if (!page.ok) return page.status === 400 ? res.status(400).json({ error: "That cursor isn't valid." }) : respondFailure(res, ROUTE, page);
  return res.status(200).json({ exposures: page.exposures.map(apiListedExposure), next_cursor: page.nextCursor });
}
