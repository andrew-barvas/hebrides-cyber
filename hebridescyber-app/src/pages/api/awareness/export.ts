// GET /api/awareness/export?format=csv|pdf|html — training completion, for
// an auditor or insurer (design §6.8). The account owner or the compliance
// contact. The PDF is drawn by htmlPdf.ts (no browser).
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { renderHtmlPdf } from "@/lib/htmlPdf";
import { checkRateLimit } from "@/lib/rateLimit";
import { assignmentsCsv, assignmentsReportHtml, exportFileName } from "@/lib/phishing/assignmentsExport";
import { awarenessCaller } from "@/lib/phishing/awarenessHttp";
import { companyNameOf } from "@/lib/phishing/templateStore";
import { listAssignments } from "@/lib/phishing/trainingAdmin";

const ROUTE = "awareness/export";
const POLICY = { max: 30, windowSeconds: 3600 };

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const format = String(req.query.format ?? "csv");
  if (!["csv", "pdf", "html"].includes(format)) return res.status(400).json({ error: "format must be csv or pdf" });
  const access = await awarenessCaller(req, res, ROUTE, await authenticateApiRequest(req), "viewAssignments");
  if (!access) return;
  const limit = await checkRateLimit(access.callerId, "awareness-export", POLICY);
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Too many exports. Try again later.", retryAfterSeconds: limit.retryAfterSeconds });
  }
  const now = new Date();
  let rows;
  try {
    rows = await listAssignments(supabaseAdmin, access.ownerId);
  } catch (err) {
    return respondInternalError(res, ROUTE, err as { message?: string });
  }
  await logAuditEvent(supabaseAdmin, { actorId: access.callerId, ownerId: access.ownerId, action: "training_assignment.exported", resourceType: "training_assignment", resourceId: access.ownerId, metadata: { owner: access.ownerId, format, rows: rows.length } });
  res.setHeader("Cache-Control", "no-store");
  if (format === "csv") {
    res.setHeader("Content-Type", "text/csv; charset=utf-8");
    res.setHeader("Content-Disposition", `attachment; filename="${exportFileName("csv", now)}"`);
    return res.status(200).send(assignmentsCsv(rows, now));
  }
  const html = assignmentsReportHtml({ company: await companyNameOf(supabaseAdmin, access.ownerId), rows, now });
  if (format === "html") {
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    return res.status(200).send(html);
  }
  try {
    const pdf = await renderHtmlPdf(html);
    res.setHeader("Content-Type", "application/pdf");
    res.setHeader("Content-Disposition", `attachment; filename="${exportFileName("pdf", now)}"`);
    return res.status(200).send(pdf);
  } catch (err) {
    return respondInternalError(res, ROUTE, err as { message?: string }, { publicMessage: "Could not produce the PDF. Try again." });
  }
}
