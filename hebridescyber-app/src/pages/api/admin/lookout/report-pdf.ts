// GET /api/admin/lookout/report-pdf?id=<report id> — an admin's preview of
// any Lookout report as the customer will get it, drafts included (marked
// DRAFT). Same renderer as /api/lookout/report-pdf (htmlPdf.ts, no browser).
import type { NextApiRequest, NextApiResponse } from "next";
import { requireAdmin, supabaseAdmin } from "@/lib/adminAuth";
import { renderHtmlPdf } from "@/lib/htmlPdf";
import { loadReportLookalikes } from "@/lib/lookoutLookalikes";
import { loadReportBreaches } from "@/lib/lookoutBreaches";
import { loadReportTrends } from "@/lib/reportTrends";
import { loadAwarenessEvidence } from "@/lib/phishing/awarenessEvidence";
import { loadFixReport } from "@/lib/threatWatch/fixReport";
import { loadEstateGallery, loadReportForPdf, lookoutPdfFileName, renderLookoutReportHtml } from "@/lib/lookoutReportPdf";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") return res.status(405).json({ error: "Method not allowed" });
  const adminId = await requireAdmin(req);
  if (!adminId) return res.status(403).json({ error: "Admin access required" });
  const id = String(req.query.id ?? "");

  let loaded;
  try {
    loaded = await loadReportForPdf(supabaseAdmin, id);
  } catch (err) {
    return res.status(500).json({ error: (err as Error).message });
  }
  if (!loaded) return res.status(404).json({ error: "Report not found" });

  const [gallery, lookalikes, breaches, trends, awareness, threats] = await Promise.all([
    loadEstateGallery(supabaseAdmin, loaded.customer, loaded.report.period_end),
    loadReportLookalikes(supabaseAdmin, loaded.customer, loaded.report.period_start, loaded.report.period_end),
    loadReportBreaches(supabaseAdmin, loaded.customer, loaded.report.period_end),
    loadReportTrends(supabaseAdmin, loaded.customer, loaded.report.period_start, loaded.report.period_end),
    loadAwarenessEvidence(supabaseAdmin, loaded.customer, new Date(`${loaded.report.period_end}T23:59:59Z`)).catch(() => null),
    loadFixReport(supabaseAdmin, loaded.customer, { period: { start: loaded.report.period_start, end: loaded.report.period_end } }),
  ]);
  const html = renderLookoutReportHtml({ report: loaded.report, items: loaded.items, gallery, lookalikes, breaches, trends, awareness, threats });
  res.setHeader("Cache-Control", "no-store");
  if (req.query.format === "html") {
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    return res.status(200).send(html);
  }
  try {
    const pdf = await renderHtmlPdf(html);
    res.setHeader("Content-Type", "application/pdf");
    res.setHeader("Content-Disposition", `attachment; filename="${loaded.report.status === "draft" ? "draft-" : ""}${lookoutPdfFileName(loaded.report)}"`);
    return res.status(200).send(pdf);
  } catch (err) {
    return res.status(500).json({ error: `PDF render failed: ${(err as Error).message}` });
  }
}
