// GET /api/threats/trends — Threat Watch trends by month for the dashboard
// (docs/THREAT-WATCH.md §3.8, src/lib/threatWatch/trends.ts): the share of
// confirmed fixes made within their deadline, the median time to fix, and how
// many exposures were open and Exposed at each month's end.
//   ?account=<owner id> for a team's
// → { trends: [{ month, partial, fixed, fixedInTime, percentInTime, medianTimeToFixMs, openExposedAtEnd }] }
// A history that can't be read is a 500, never a row of zeros. Anyone on the
// account, Pro and up, session only.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { checkRateLimit } from "@/lib/rateLimit";
import { respondFailure, threatAccountAccess, threatBoardOpen } from "@/lib/threatWatch/http";
import { loadTrendEvents, monthlyTrends } from "@/lib/threatWatch/trends";

const ROUTE = "threats/trends";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!threatBoardOpen(req, res, ["GET"])) return;
  const caller = await authenticateApiRequest(req);
  const access = await threatAccountAccess(req, res, ROUTE, caller, "view");
  if (!access) return;
  const limit = await checkRateLimit(access.callerId, "threat-trends", { max: 120, windowSeconds: 3600 });
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Too many requests. Try again later.", code: "rate_limited" });
  }
  const events = await loadTrendEvents(supabaseAdmin, access.ownerId, null);
  if (!events) return respondFailure(res, ROUTE, { status: 500, error: "could not read the exposure history" });
  res.setHeader("Cache-Control", "private, no-store");
  return res.status(200).json({ trends: monthlyTrends(events, new Date()) });
}
