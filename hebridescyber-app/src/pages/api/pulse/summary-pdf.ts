// GET /api/pulse/summary-pdf — Pulse as a one-page PDF (src/lib/pulseSummaryPdf.ts),
// with the same figures and the same ?account= as GET /api/pulse.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { resolveFindingAccount } from "@/lib/findingAccess";
import { renderHtmlPdf } from "@/lib/htmlPdf";
import { loadPulse } from "@/lib/pulse";
import { loadPulseTrend } from "@/lib/pulseHistory";
import { SUMMARY_CHANGE_DAYS, renderPulseSummaryHtml, summaryFileName } from "@/lib/pulseSummaryPdf";
import { checkRateLimit } from "@/lib/rateLimit";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Unauthorized" });

  const limit = await checkRateLimit(caller.ownerId, "pulse-pdf", { max: 30, windowSeconds: 60 * 60 });
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Too many requests. Please try again shortly." });
  }

  try {
    const account = await resolveFindingAccount(supabaseAdmin, caller, req.query.account, "view");
    if (!account.ok) return res.status(account.status).json({ error: account.error });
    const { ownerId } = account;
    const shared = ownerId !== caller.ownerId;
    const [pulse, trend, profile] = await Promise.all([
      loadPulse(supabaseAdmin, ownerId, new Date(), { changeDays: SUMMARY_CHANGE_DAYS, shared }),
      // Only a comparison and a name: the page still answers without them.
      loadPulseTrend(supabaseAdmin, ownerId).catch((err: Error) => {
        console.error("[pulse/summary-pdf] trend could not be read:", err.message);
        return null;
      }),
      supabaseAdmin.from("users").select("company_name, email").eq("id", ownerId).maybeSingle(),
    ]);
    // A team member can hold several accounts' copies: one that can't say whose it is isn't given out.
    if (profile.error && shared) throw new Error(profile.error.message);
    if (profile.error) console.error("[pulse/summary-pdf] company name could not be read:", profile.error.message);
    const owner = profile.data as { company_name: string | null; email: string | null } | null;
    const company = owner?.company_name?.trim() || (shared ? (owner?.email ?? null) : null);
    const pdf = await renderHtmlPdf(renderPulseSummaryHtml({ pulse, trend, company }));
    res.setHeader("Cache-Control", "private, no-store");
    res.setHeader("Content-Type", "application/pdf");
    res.setHeader("Content-Disposition", `attachment; filename="${summaryFileName(pulse.generatedAt, shared ? (company ?? undefined) : undefined)}"`);
    return res.status(200).send(pdf);
  } catch (err) {
    return respondInternalError(res, "pulse/summary-pdf", err as Error, { publicMessage: "Could not produce the PDF. Try again in a minute." });
  }
}
