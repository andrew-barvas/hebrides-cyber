// Who may see an engagement's report, for the customer routes
// (/api/engagements/<id>/report and /report-pdf). The engagement's owner, from a
// logged-in session (never an API key, as the engagement page itself), or an
// admin. A draft, a missing report and someone else's engagement all answer 404,
// so a report's existence isn't revealed before it is published.
import type { NextApiRequest, NextApiResponse } from "next";
import { supabaseAdmin, type ApiCaller } from "./apiAuth";
import { respondInternalError } from "./apiError";
import { logAuditEvent } from "./audit";
import { resolveEngagementAccess } from "./engagementAccess";
import type { EngagementRow } from "./engagements";
import type { ReportStatus } from "./lookoutReports";

export type CustomerReport = { id: string; status: ReportStatus; summary: string; published_at: string | null; acknowledged_at: string | null; updated_at?: string };
export type CustomerReportAccess = { report: CustomerReport; engagement: EngagementRow; callerId: string; isOwner: boolean };

const WORDS = { notFound: "Report not found", keyRefused: "Engagement reports can only be viewed from a logged-in session, not with an API key." };

/**
 * Records that the customer took a copy of their report away. An admin's look is
 * already on record (resolveEngagementAccess). It never holds the download up.
 */
export async function auditReportDownload(access: CustomerReportAccess, format: "pdf" | "docx" | "json", version: "full" | "board" | number): Promise<void> {
  if (!access.isOwner) return;
  await logAuditEvent(supabaseAdmin, { actorId: access.callerId, ownerId: access.engagement.owner, action: "engagement_report.downloaded", resourceType: "engagement", resourceId: access.engagement.id, metadata: { format, version } });
}

/**
 * The published report the caller may see, or null once an answer has been sent.
 * The route authenticates the caller itself (authenticateApiRequest), so the
 * route-protection check (rate-limit-coverage.test.ts) sees it in the route.
 */
export async function resolveCustomerReport(req: NextApiRequest, res: NextApiResponse, route: string, caller: ApiCaller | null): Promise<CustomerReportAccess | null> {
  const access = await resolveEngagementAccess(req, res, route, caller, WORDS);
  if (!access) return null;
  const { data, error } = await supabaseAdmin.from("engagement_reports").select("id, status, summary, published_at, acknowledged_at, updated_at, scanner_results").eq("engagement_id", access.engagement.id).maybeSingle();
  if (error) {
    respondInternalError(res, route, error, { publicMessage: "Could not load the report" });
    return null;
  }
  const report = data as CustomerReport | null;
  if (!report || report.status === "draft") {
    res.status(404).json({ error: WORDS.notFound });
    return null;
  }
  return { report, ...access };
}
