// GET /api/engagements/<id>/watch → { watch: { <report item id>: { state, at } } }:
// what the customer's regular scans have said about each fixed finding since its
// retest (src/lib/testFindingWatch.ts). Apart from the report, because it opens
// stored scans. Reads only: no traffic is sent and no scan is started.
// A logged-in session only, once the report is published.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { resolveCustomerReport } from "@/lib/engagementReportAccess";
import { fixedItems, watchFixed } from "@/lib/testFindingWatch";

const ROUTE = "engagements/[id]/watch";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const access = await resolveCustomerReport(req, res, ROUTE, await authenticateApiRequest(req));
  if (!access) return;
  const { report, engagement } = access;
  const FAILED = { publicMessage: "Could not check what later scans looked for" };
  const { data, error } = await supabaseAdmin.from("engagement_report_items").select("id, host, check_id, severity, outcome, retest_status, retested_at").eq("report_id", report.id).eq("included", true).eq("retest_status", "fixed");
  if (error) return respondInternalError(res, ROUTE, error, FAILED);
  res.setHeader("Cache-Control", "private, no-store");
  try {
    return res.status(200).json({ watch: Object.fromEntries(await watchFixed(supabaseAdmin, engagement.owner, fixedItems(data ?? [], engagement.id))) });
  } catch (err) {
    return respondInternalError(res, ROUTE, err as Error, FAILED);
  }
}
