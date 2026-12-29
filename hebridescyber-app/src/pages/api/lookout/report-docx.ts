// GET /api/lookout/report-docx?id=<report id>: the signed-in customer's
// published Lookout report as a Word document. The same access rules and
// content as /report-pdf: it is made from the same HTML (htmlDocx.ts), and the
// two share one rate limit. A Word file can be edited, so it says so.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { renderHtmlDocx } from "@/lib/htmlDocx";
import { loadEstateGallery, lookoutPdfFileName, renderLookoutReportHtml } from "@/lib/lookoutReportPdf";
import { loadLookoutReport } from "@/lib/lookoutReportVersions";
import { checkRateLimit } from "@/lib/rateLimit";

const ROUTE = "lookout/report-docx";
const NOTE = "This is a copy you can edit. Check anything you rely on against the PDF from the report's page.";
const NOT_FOUND = { error: "Report not found" };

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  const id = String(req.query.id ?? "");
  if (!/^[0-9a-f-]{36}$/i.test(id)) return res.status(404).json(NOT_FOUND);

  const read = await loadLookoutReport(supabaseAdmin, id);
  if (!read.ok) return respondInternalError(res, ROUTE, read.error);
  const loaded = read.data;
  if (!loaded || loaded.report.customer !== caller.ownerId || loaded.report.status === "draft") return res.status(404).json(NOT_FOUND);

  const limit = await checkRateLimit(caller.ownerId, "lookout-report-pdf");
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Rate limit exceeded. Try again later.", retryAfterSeconds: limit.retryAfterSeconds });
  }

  try {
    const { report, content } = loaded;
    const gallery = await loadEstateGallery(supabaseAdmin, report.customer, report.period_end);
    const docx = await renderHtmlDocx(renderLookoutReportHtml({ ...content, report: { ...report, summary: content.summary }, gallery }), { note: NOTE });
    res.setHeader("Cache-Control", "private, no-store");
    res.setHeader("Content-Type", "application/vnd.openxmlformats-officedocument.wordprocessingml.document");
    res.setHeader("Content-Disposition", `attachment; filename="${lookoutPdfFileName(report).replace(/\.pdf$/, ".docx")}"`);
    return res.status(200).send(docx);
  } catch (err) {
    return respondInternalError(res, ROUTE, err as Error, { publicMessage: "Could not produce the Word file. Try again." });
  }
}
