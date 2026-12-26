// GET /api/threats/portfolio/metrics — how long alerts and fixes took for
// each client over the last year, and over them all (docs/THREAT-WATCH.md
// §3.6, §18 phase 6). Gated as /api/threats/portfolio. It reads the event log,
// not the summaries, so the page loads it after the counts.
//   → { metrics } (src/lib/threatWatch/portfolioView.ts)
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { threatBoardOpen, threatPortfolioGate } from "@/lib/threatWatch/http";
import { loadPortfolioMetrics } from "@/lib/threatWatch/portfolio";

const ROUTE = "threats/portfolio/metrics";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!threatBoardOpen(req, res)) return;
  const caller = await authenticateApiRequest(req);
  if (!(await threatPortfolioGate(res, ROUTE, caller)) || !caller) return;
  try {
    const metrics = await loadPortfolioMetrics(supabaseAdmin, caller.ownerId);
    res.setHeader("Cache-Control", "private, no-store");
    return res.status(200).json({ metrics });
  } catch (err) {
    return respondInternalError(res, ROUTE, err as Error);
  }
}
