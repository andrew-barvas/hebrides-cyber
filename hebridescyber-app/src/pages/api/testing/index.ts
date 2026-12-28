// GET /api/testing → { engagements }: the ones the signed-in tester is assigned to
// now (migration 168). Session with two-step sign-in only. Anyone else gets an
// empty list, which says nothing about whether testers or engagements exist.
import type { NextApiRequest, NextApiResponse } from "next";
import { supabaseAdmin } from "@/lib/adminAuth";
import { requireTester } from "@/lib/engagementStaff";
import { loadEngagement, sendEngagementFailure } from "@/lib/engagements";
import { NEEDS_TWO_STEP, testerEngagement, type TesterEngagement } from "@/lib/testerView";

const ROUTE = "testing";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const tester = await requireTester(req);
  if (!tester) return res.status(401).json({ error: NEEDS_TWO_STEP });
  const engagements: TesterEngagement[] = [];
  for (const a of tester.assignments) {
    const loaded = await loadEngagement(supabaseAdmin, a.engagement_id);
    if (loaded.status === "not_found") continue;
    if (loaded.status !== "ok") return sendEngagementFailure(res, ROUTE, loaded);
    engagements.push(testerEngagement(loaded.data, a));
  }
  res.setHeader("Cache-Control", "private, no-store");
  return res.status(200).json({ engagements });
}
