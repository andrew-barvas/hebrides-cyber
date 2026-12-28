// GET /api/testing/<engagement id> → the cut-down record a tester works from
// (src/lib/testerView.ts). One they aren't assigned to is a 404, like one that
// doesn't exist. What they record goes through the admin routes that
// engagementStaff.ts opens to them.
import type { NextApiRequest, NextApiResponse } from "next";
import { supabaseAdmin } from "@/lib/adminAuth";
import { auditEvidenceRead } from "@/lib/engagementHandling";
import { requireTester } from "@/lib/engagementStaff";
import { loadEngagement, loadEngagementView, sendEngagementFailure } from "@/lib/engagements";
import { isUuid } from "@/lib/exploitabilityApi";
import { NEEDS_TWO_STEP, testerView } from "@/lib/testerView";

const ROUTE = "testing/[id]";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const id = req.query.id;
  if (!isUuid(id)) return sendEngagementFailure(res, ROUTE, { status: "not_found" });
  const tester = await requireTester(req, id);
  if (!tester) return res.status(401).json({ error: NEEDS_TWO_STEP });
  const [assignment] = tester.assignments;
  if (!assignment) return sendEngagementFailure(res, ROUTE, { status: "not_found" });
  const loaded = await loadEngagement(supabaseAdmin, id);
  if (loaded.status !== "ok") return sendEngagementFailure(res, ROUTE, loaded);
  const view = await loadEngagementView(supabaseAdmin, loaded.data);
  if (view.status !== "ok") return sendEngagementFailure(res, ROUTE, view);
  await auditEvidenceRead(supabaseAdmin, tester.id, id, "engagement");
  res.setHeader("Cache-Control", "private, no-store");
  return res.status(200).json(testerView(view.data, assignment));
}
