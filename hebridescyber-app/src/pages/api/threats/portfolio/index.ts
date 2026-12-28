// GET /api/threats/portfolio — every account the caller can see, against
// every published threat (docs/THREAT-WATCH.md §18 phase 6). Session only,
// behind THREAT_WATCH_ENABLED, on the CALLER's plan: Agency or Lookout Assured.
//   → { portfolio } (src/lib/threatWatch/portfolioView.ts)
//   ?format=csv → one row per client and threat, rate limited and audited
//   ?format=pdf → the internal all-clients report (portfolioReport.ts), every
//                 page marked internal, no branding; the same limit and audit
// What one client shows still follows that client's own plan. Read only: each
// change is made on the client's own threat page, where the role decides.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { checkRateLimit } from "@/lib/rateLimit";
import { threatBoardOpen, threatPortfolioGate } from "@/lib/threatWatch/http";
import { loadPortfolio } from "@/lib/threatWatch/portfolio";
import { renderPortfolioReport } from "@/lib/threatWatch/portfolioReport";
import { portfolioCsv, type Portfolio } from "@/lib/threatWatch/portfolioView";

const ROUTE = "threats/portfolio";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!threatBoardOpen(req, res)) return;
  const caller = await authenticateApiRequest(req);
  if (!(await threatPortfolioGate(res, ROUTE, caller)) || !caller) return;
  const format = req.query.format ?? "json";
  if (format !== "json" && format !== "csv" && format !== "pdf") return res.status(400).json({ error: "format must be csv, pdf or json" });
  if (format !== "json") {
    const limit = await checkRateLimit(caller.ownerId, "threat-portfolio-export", { max: 20, windowSeconds: 60 * 60 });
    if (!limit.allowed) {
      res.setHeader("Retry-After", String(limit.retryAfterSeconds));
      return res.status(429).json({ error: "Too many exports. Try again later.", retryAfterSeconds: limit.retryAfterSeconds });
    }
  }

  let portfolio: Portfolio;
  try {
    portfolio = await loadPortfolio(supabaseAdmin, caller.ownerId);
  } catch (err) {
    return respondInternalError(res, ROUTE, err as Error);
  }
  res.setHeader("Cache-Control", "private, no-store");
  if (format === "json") return res.status(200).json({ portfolio });

  // A file outlives the page's warning, so one without the clients isn't handed out.
  if (!portfolio.clientsRead) return respondInternalError(res, ROUTE, { message: "could not read the caller's teams" }, { publicMessage: "We couldn't read your list of clients, so the file would be incomplete. Try again." });
  await logAuditEvent(supabaseAdmin, {
    actorId: caller.ownerId,
    ownerId: caller.ownerId,
    action: "threat_portfolio.exported",
    resourceType: "threat_portfolio",
    metadata: { format, accounts: portfolio.clients.length, threats: portfolio.threats.length },
  });
  if (format === "pdf") {
    let file;
    try {
      file = await renderPortfolioReport(portfolio, "pdf");
    } catch (err) {
      return respondInternalError(res, ROUTE, err as Error);
    }
    res.setHeader("Content-Type", file.contentType);
    res.setHeader("Content-Disposition", `attachment; filename="${file.filename}"`);
    return res.status(200).send(file.content);
  }
  res.setHeader("Content-Type", "text/csv; charset=utf-8");
  res.setHeader("Content-Disposition", `attachment; filename="threat-watch-clients-${portfolio.generatedAt.slice(0, 10)}.csv"`);
  return res.status(200).send(portfolioCsv(portfolio));
}
