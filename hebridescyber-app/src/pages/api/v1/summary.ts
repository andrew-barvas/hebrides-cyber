// GET /api/v1/summary: the Overview's counts for the key's own account, on
// every plan (src/lib/apiSummary.ts, docs/API.md). Needs the summary:read
// scope, which no key has until someone adds it.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiScope, respondAuthFailure, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { loadApiSummary } from "@/lib/apiSummaryLoader";
import { checkRateLimit } from "@/lib/rateLimit";

const ROUTE = "v1/summary";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const auth = await authenticateApiScope(req, "summary:read");
  if (!auth.ok) return respondAuthFailure(res, auth);
  const { ownerId } = auth.caller;

  // Its own limit, so a busy script can't use up the dashboard's.
  const limit = await checkRateLimit(ownerId, "api-summary", { max: 60, windowSeconds: 60 * 60 });
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Rate limit exceeded", retry_after_seconds: limit.retryAfterSeconds });
  }

  try {
    const summary = await loadApiSummary(supabaseAdmin, ownerId);
    res.setHeader("Cache-Control", "private, no-store");
    return res.status(200).json(summary);
  } catch (err) {
    return respondInternalError(res, ROUTE, err as Error, { publicMessage: "Could not load your summary." });
  }
}
