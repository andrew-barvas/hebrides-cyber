// Who may see an engagement's report, for the customer routes
// (/api/engagements/<id>/report and /report-pdf). The engagement's owner, from a
// logged-in session (never an API key, as the engagement page itself), or an
// admin. A draft, a missing report and someone else's engagement all answer 404,
// so a report's existence isn't revealed before it is published.
import type { NextApiRequest, NextApiResponse } from "next";
import { requireAdmin } from "./adminAuth";
import { authenticateApiRequest, supabaseAdmin } from "./apiAuth";
import { respondInternalError } from "./apiError";
import { loadEngagement, sendEngagementFailure, type EngagementRow } from "./engagements";
import { isUuid } from "./exploitabilityApi";
import type { ReportStatus } from "./lookoutReports";

export type CustomerReport = { id: string; status: ReportStatus; summary: string; published_at: string | null; acknowledged_at: string | null };
export type CustomerReportAccess = { report: CustomerReport; engagement: EngagementRow; callerId: string; isOwner: boolean };

const NOT_FOUND = { error: "Report not found" };

/** The published report the caller may see, or null once an answer has been sent. */
export async function resolveCustomerReport(req: NextApiRequest, res: NextApiResponse, route: string): Promise<CustomerReportAccess | null> {
  const caller = await authenticateApiRequest(req);
  if (!caller) {
    res.status(401).json({ error: "Unauthorized" });
    return null;
  }
  if (caller.via !== "session") {
    res.status(403).json({ error: "Engagement reports can only be viewed from a logged-in session, not with an API key." });
    return null;
  }
  const id = req.query.id;
  if (!isUuid(id)) {
    res.status(404).json(NOT_FOUND);
    return null;
  }
  const loaded = await loadEngagement(supabaseAdmin, id);
  if (loaded.status !== "ok") {
    sendEngagementFailure(res, route, loaded);
    return null;
  }
  const isOwner = loaded.data.owner === caller.ownerId;
  if (!isOwner && !(await requireAdmin(req))) {
    res.status(404).json(NOT_FOUND);
    return null;
  }
  const { data, error } = await supabaseAdmin.from("engagement_reports").select("id, status, summary, published_at, acknowledged_at").eq("engagement_id", id).maybeSingle();
  if (error) {
    respondInternalError(res, route, error, { publicMessage: "Could not load the report" });
    return null;
  }
  const report = data as CustomerReport | null;
  if (!report || report.status === "draft") {
    res.status(404).json(NOT_FOUND);
    return null;
  }
  return { report, engagement: loaded.data, callerId: caller.ownerId, isOwner };
}
