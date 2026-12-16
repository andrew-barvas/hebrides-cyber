// GET /api/threats/exposures — exposures across every threat
// (docs/THREAT-WATCH.md §3.8, §7.2).
//   ?<filters>  src/lib/threatWatch/filters.ts; an unknown one is 400
//   ?sort=priority|due|first_seen|asset   ?group=threat|asset|owner|tag
//   ?cursor=&limit=   ?account=<owner id> for a team's
//   → { exposures, nextCursor, total, groups }
// `total` and `groups` come with the first page only. total is null when it
// couldn't be counted. Session only, Pro and up.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { readLimit } from "@/lib/threatWatch/apiV1";
import { countExposures, loadExposureGroups, loadExposureList } from "@/lib/threatWatch/exposureList";
import { parseExposureQuery } from "@/lib/threatWatch/filters";
import { respondFailure, threatAccountAccess, threatBoardOpen } from "@/lib/threatWatch/http";

const ROUTE = "threats/exposures";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!threatBoardOpen(req, res)) return;
  const caller = await authenticateApiRequest(req);
  const access = await threatAccountAccess(req, res, ROUTE, caller, "view");
  if (!access) return;

  const query = parseExposureQuery(req.query, ["account", "cursor", "limit"]);
  if (!query.ok) return res.status(400).json({ error: query.error });
  const limit = readLimit(req.query.limit);
  if (limit === null) return res.status(400).json({ error: "limit must be a number from 1 to 100" });
  const cursor = typeof req.query.cursor === "string" && req.query.cursor ? req.query.cursor : null;

  const scope = { ownerId: access.ownerId, viewerId: access.callerId, now: new Date() };
  const [page, total, groups] = await Promise.all([
    loadExposureList(supabaseAdmin, scope, { filters: query.filters, sort: query.sort, cursor, limit }),
    cursor ? null : countExposures(supabaseAdmin, scope, query.filters),
    cursor || !query.group ? null : loadExposureGroups(supabaseAdmin, scope, query.filters, query.group),
  ]);
  if (!page.ok) return respondFailure(res, ROUTE, page);
  if (groups && !groups.ok) return respondFailure(res, ROUTE, groups);
  res.setHeader("Cache-Control", "private, no-store");
  return res.status(200).json({ exposures: page.exposures, nextCursor: page.nextCursor, total, groups: groups ? groups.groups : null });
}
