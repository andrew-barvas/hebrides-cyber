// On-demand AI-tailored remediation for a single finding — POST { checkId }.
// Session or API key (read-mostly, no account-level side effects, so it
// follows /api/v1/scans' dual-auth rather than keys.ts/shares.ts's
// session-only restriction).
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { recordUsage } from "@/lib/accountUsage";
import { aiCallsLeft } from "@/lib/ai/allowance";
import { generateAiRemediation } from "@/lib/aiRemediation";
import { checkRateLimit } from "@/lib/rateLimit";
import type { Finding, ScanResults } from "@/lib/scanners";
import { parseBody } from "@/lib/validate";
import { respondInternalError } from "@/lib/apiError";

const bodySchema = z.object({
  checkId: z.string().min(1, "checkId is required"),
});

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") return res.status(405).json({ error: "Method not allowed" });

  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });

  // E-12 (docs/ENHANCEMENTS.md): uncapped Azure OpenAI token spend per call,
  // one of only 2 of ~30 routes with any rate limit before this.
  const limit = await checkRateLimit(caller.ownerId, "ai-fix");
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Rate limit exceeded — try again later", retryAfterSeconds: limit.retryAfterSeconds });
  }

  const scanId = req.query.id as string;
  const parsed = parseBody(bodySchema, req.body, res);
  if (!parsed) return;
  const { checkId } = parsed;

  const { data: scan, error: scanError } = await supabaseAdmin.from("scans").select("id, owner").eq("id", scanId).maybeSingle();
  if (scanError) return respondInternalError(res, "scans/[id]/ai-fix", scanError);
  if (!scan) return res.status(404).json({ error: "Scan not found" });
  if (scan.owner !== caller.ownerId) return res.status(403).json({ error: "Forbidden" });

  const { data: result, error: resultError } = await supabaseAdmin
    .from("scan_results")
    .select("results")
    .eq("scan_id", scanId)
    .order("created_at", { ascending: false })
    .limit(1)
    .maybeSingle();
  if (resultError) return respondInternalError(res, "scans/[id]/ai-fix", resultError);
  if (!result) return res.status(404).json({ error: "No results for this scan yet" });

  const stored = result.results as ScanResults & { findings?: Finding[] };
  const finding = (stored.findings ?? []).find((f) => f.checkId === checkId);
  if (!finding) return res.status(404).json({ error: `No finding with checkId "${checkId}" on this scan` });

  const technologies = stored.fingerprint?.status === "checked" ? stored.fingerprint.technologies : [];

  if (!(await aiCallsLeft(supabaseAdmin, caller.ownerId))) {
    return res.status(429).json({ error: "This account has used all its AI-tailored fixes for this month. More are available from the 1st. Until then, use the standard fix shown with the finding.", code: "monthly_limit" });
  }

  const outcome = await generateAiRemediation(finding, technologies);

  if (outcome.status === "not_configured") {
    return res.status(501).json({ error: "AI-tailored remediation is not configured on this deployment." });
  }
  await recordUsage(supabaseAdmin, caller.ownerId, "ai_call");
  if (outcome.status === "error") {
    return respondInternalError(res, "scans/[id]/ai-fix", outcome, { status: 502, publicMessage: "We couldn't write a tailored fix just now. Please try again, or use the standard fix shown with the finding." });
  }
  return res.status(200).json({ guidance: outcome.guidance });
}
