// /api/engagements/<id>/report — the engagement's published report (migration 106).
//   GET  → { report, items }: the included items, in priority order
//   POST { action: "acknowledge" } → records "I've read this report", once, by
//        the engagement's owner (an admin can read but not acknowledge for them).
// A logged-in session only. Drafts, missing reports and other customers'
// engagements answer 404 (engagementReportAccess.ts). Acknowledging is not
// acceptance of any risk.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { resolveCustomerReport } from "@/lib/engagementReportAccess";
import { parseBody } from "@/lib/validate";

const ROUTE = "engagements/[id]/report";
const ackSchema = z.object({ action: z.literal("acknowledge") });

/** What the customer sees of each item: no internal scan ids. */
const ITEM_COLUMNS = "id, host, check_id, severity, title, priority, outcome, exploitability_band, evidence, business_impact, remediation, analyst_note, attack_refs, cvss_vector, retest_status, retested_at, found_at";
const REPORT_COLUMNS = "id, status, summary, published_at, acknowledged_at";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET" && req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const access = await resolveCustomerReport(req, res, ROUTE, await authenticateApiRequest(req));
  if (!access) return;
  const { report, engagement } = access;

  if (req.method === "GET") {
    const { data: items, error } = await supabaseAdmin.from("engagement_report_items").select(ITEM_COLUMNS).eq("report_id", report.id).eq("included", true).order("priority", { ascending: true });
    if (error) return respondInternalError(res, ROUTE, error, { publicMessage: "Could not load the report" });
    res.setHeader("Cache-Control", "private, no-store");
    return res.status(200).json({ report, items: items ?? [] });
  }

  const body = parseBody(ackSchema, req.body, res);
  if (!body) return;
  if (!access.isOwner) return res.status(403).json({ error: "Only the customer can acknowledge their report." });
  if (report.status !== "published") return res.status(409).json({ error: "This report has already been acknowledged." });
  const now = new Date().toISOString();
  const { data: saved, error } = await supabaseAdmin
    .from("engagement_reports")
    .update({ status: "acknowledged", acknowledged_at: now, acknowledged_by: access.callerId, updated_at: now })
    .eq("id", report.id)
    .eq("status", "published")
    .select(REPORT_COLUMNS)
    .maybeSingle();
  if (error) return respondInternalError(res, ROUTE, error, { publicMessage: "Could not record your acknowledgement" });
  // Another tab acknowledged (or an admin took it back to draft) in between.
  if (!saved) return res.status(409).json({ error: "This report changed while you were reading it. Reload and try again." });
  await logAuditEvent(supabaseAdmin, { actorId: access.callerId, action: "engagement_report.acknowledged", resourceType: "engagement_report", resourceId: report.id, metadata: { engagement_id: engagement.id } });
  return res.status(200).json({ report: saved });
}
