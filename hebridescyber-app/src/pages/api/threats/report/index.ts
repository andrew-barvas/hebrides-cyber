// GET /api/threats/report — a Threat Watch report, run now (docs/THREAT-WATCH.md
// §3.8, §7.2, E-80 phase 7b, src/lib/threatWatch/reportBuilder.ts).
//   ?view=<saved view id>      the view's rows; leave it out for every exposure
//   ?format=pdf|csv|json       pdf by default
//   ?sections=headline,trends  any of board_summary, headline, by_threat,
//                              by_asset, overdue, approvals, mitigations,
//                              coverage, trends, software (all but board_summary
//                              and software by default)
//   ?account=<owner id>        for a team's
// → the file. Anyone on the account, Pro and up, session only, 20 an hour.
// One account per report: the internal all-clients one is ?format=pdf on /api/threats/portfolio.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { logAuditEvent } from "@/lib/audit";
import { checkRateLimit } from "@/lib/rateLimit";
import { respondFailure, threatAccountAccess, threatBoardOpen } from "@/lib/threatWatch/http";
import { gatherThreatReport, parseSections, REPORT_FORMATS, type ReportFormat } from "@/lib/threatWatch/reportBuilder";
import { renderThreatReportFile } from "@/lib/threatWatch/threatReportSchedule";
import { UUID_RE } from "@/lib/threatWatch/apiV1";
import { loadAssignees } from "@/lib/findingAssignments";

const ROUTE = "threats/report";
const REPORT_RATE_LIMIT = { max: 20, windowSeconds: 3600 };

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!threatBoardOpen(req, res, ["GET"])) return;
  const caller = await authenticateApiRequest(req);
  const access = await threatAccountAccess(req, res, ROUTE, caller, "view");
  if (!access) return;

  const viewId = typeof req.query.view === "string" && req.query.view ? req.query.view : null;
  if (viewId !== null && !UUID_RE.test(viewId)) return res.status(404).json({ error: "View not found", code: "view_missing" });
  const format = (typeof req.query.format === "string" && req.query.format ? req.query.format : "pdf") as ReportFormat;
  if (!REPORT_FORMATS.includes(format)) return res.status(400).json({ error: `format must be one of ${REPORT_FORMATS.join(", ")}` });
  const sections = parseSections(req.query.sections);
  if (!sections) return res.status(400).json({ error: "sections must be a comma-separated list of known sections" });

  const limit = await checkRateLimit(access.callerId, "threat-report", REPORT_RATE_LIMIT);
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "You've made a lot of reports this hour. Try again later.", code: "rate_limited" });
  }

  const gathered = await gatherThreatReport(supabaseAdmin, { ownerId: access.ownerId, viewerId: access.callerId, role: access.role, viewId, sections });
  if (!gathered.ok) return respondFailure(res, ROUTE, gathered);
  const team = await loadAssignees(supabaseAdmin, access.ownerId);
  const accountLabel = (team.ok && team.assignees.find((p) => p.id === access.ownerId)?.email) || "Your account";
  let file;
  try {
    file = await renderThreatReportFile(gathered.data, format, { accountLabel });
  } catch (err) {
    return respondFailure(res, ROUTE, { status: 500, error: `report render failed: ${(err as Error).message}` });
  }
  await logAuditEvent(supabaseAdmin, {
    actorId: access.callerId,
    ownerId: access.ownerId,
    action: "threat_report.run",
    resourceType: "threat_report",
    resourceId: viewId,
    metadata: { format, sections, rows: gathered.data.rows.length, truncated: gathered.data.truncated },
  });
  res.setHeader("Cache-Control", "private, no-store");
  res.setHeader("Content-Type", file.contentType);
  res.setHeader("Content-Disposition", `attachment; filename="${file.filename}"`);
  return res.status(200).send(file.content);
}
