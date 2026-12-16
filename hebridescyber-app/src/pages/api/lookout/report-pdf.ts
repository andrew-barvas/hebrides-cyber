// GET /api/lookout/report-pdf?id=<report id> — the signed-in customer's
// published Lookout report as a dated PDF, with the estate gallery
// (lookoutReportPdf.ts). Drafts and other customers' reports answer 404, as
// /api/lookout/reports/<id> does. Rate-limited. The PDF is drawn by
// htmlPdf.ts (pdf-lib, no browser: SWA managed Functions have no Chromium).
// ?format=html returns the HTML instead (for checking the layout).
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { checkRateLimit } from "@/lib/rateLimit";
import { renderHtmlPdf } from "@/lib/htmlPdf";
import { loadReportLookalikes } from "@/lib/lookoutLookalikes";
import { loadReportBreaches } from "@/lib/lookoutBreaches";
import { loadReportTrends } from "@/lib/reportTrends";
import { loadAwarenessEvidence } from "@/lib/phishing/awarenessEvidence";
import { loadFixReport } from "@/lib/threatWatch/fixReport";
import { loadEstateGallery, loadReportForPdf, lookoutPdfFileName, renderLookoutReportHtml } from "@/lib/lookoutReportPdf";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") return res.status(405).json({ error: "Method not allowed" });
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  const id = String(req.query.id ?? "");
  if (!/^[0-9a-f-]{36}$/i.test(id)) return res.status(404).json({ error: "Report not found" });

  let loaded;
  try {
    loaded = await loadReportForPdf(supabaseAdmin, id);
  } catch (err) {
    return respondInternalError(res, "lookout/report-pdf", err as Error);
  }
  if (!loaded || loaded.customer !== caller.ownerId || loaded.report.status === "draft") return res.status(404).json({ error: "Report not found" });

  const limit = await checkRateLimit(caller.ownerId, "lookout-report-pdf");
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Rate limit exceeded — try again later", retryAfterSeconds: limit.retryAfterSeconds });
  }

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
    res.setHeader("Content-Disposition", `attachment; filename="${lookoutPdfFileName(loaded.report)}"`);
    return res.status(200).send(pdf);
  } catch (err) {
    return respondInternalError(res, "lookout/report-pdf", err as Error, { publicMessage: "Could not produce the PDF. Try again." });
  }
}
