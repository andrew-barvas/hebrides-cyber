// GET /api/portfolio-report — every site the account monitors, in one
// client-ready PDF (src/lib/portfolioReport.ts): worst site first, issues
// shared across sites, top priorities per site, white-labelled with the
// Agency's branding. `?client=<id>` covers one client's sites and names them
// (src/lib/clients.ts). `?account=<owner id>` is an agency's whose team you're
// on, signed in (clientsHttp.ts). `?format=html` returns the same report as HTML.
//
// Agency plan (planAccess.ts), session or API key (agencies automate their
// monthly client packs), rate-limited. The PDF is drawn by htmlPdf.ts
// (pdf-lib, no browser: SWA managed Functions have no Chromium), streamed and
// never stored, so there is nothing to expire or to erase with the account.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { planGate } from "@/lib/planAccess";
import { checkRateLimit } from "@/lib/rateLimit";
import { loadClients, sitesOfClient } from "@/lib/clients";
import { clientsAccount } from "@/lib/clientsHttp";
import { loadPortfolioInput } from "@/lib/portfolioData";
import { renderPortfolioReportHtml } from "@/lib/portfolioReport";
import { renderHtmlPdf } from "@/lib/htmlPdf";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") return res.status(405).json({ error: "Method not allowed" });

  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });

  const ownerId = await clientsAccount(caller, req.query.account, res);
  if (!ownerId) return;
  const gate = await planGate(supabaseAdmin, ownerId, "agency");
  if (gate === "error") return respondInternalError(res, "portfolio-report", { message: "plan check failed" }, { publicMessage: "Could not check your plan — try again." });
  if (gate === "denied") return res.status(403).json({ error: "The portfolio report is part of the Agency plan.", code: "plan_required" });

  const limit = await checkRateLimit(caller.ownerId, "portfolio-report");
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Rate limit exceeded — try again later", retryAfterSeconds: limit.retryAfterSeconds });
  }

  let input;
  try {
    input = await loadPortfolioInput(supabaseAdmin, ownerId);
  } catch (err) {
    return respondInternalError(res, "portfolio-report", err as Error, { publicMessage: "Could not load your sites — try again." });
  }
  if (req.query.client !== undefined) {
    const known = await loadClients(supabaseAdmin, ownerId);
    if (!known.ok) return respondInternalError(res, "portfolio-report", { message: known.error }, { publicMessage: "Could not load your clients. Try again." });
    const client = known.clients.find((c) => c.id === req.query.client);
    if (!client) return res.status(404).json({ error: "Client not found", code: "no_client" });
    input = { ...sitesOfClient(input, known.clientOf, client.id), clientName: client.name, clientLogoUrl: client.logo_url ?? undefined };
    if (input.sites.length === 0) return res.status(404).json({ error: "This client has no monitored sites yet.", code: "no_client_sites" });
  }
  if (input.sites.length === 0) {
    return res.status(404).json({ error: "No monitored sites yet. Add sites under Assets first.", code: "no_sites" });
  }

  const html = renderPortfolioReportHtml(input);
  if (req.query.format === "html") {
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    return res.status(200).send(html);
  }

  let pdf: Buffer;
  try {
    pdf = await renderHtmlPdf(html);
  } catch (err) {
    return respondInternalError(res, "portfolio-report", err as Error, { publicMessage: "Could not produce the PDF. Try again." });
  }
  const date = (input.now ?? new Date()).toISOString().slice(0, 10);
  res.setHeader("Content-Type", "application/pdf");
  res.setHeader("Content-Disposition", `attachment; filename="${input.branding ? "security" : "hebridescyber"}-portfolio-${date}.pdf"`);
  return res.status(200).send(pdf);
}
