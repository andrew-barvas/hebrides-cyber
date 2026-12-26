// GET /api/pulse — the estate summary at the top of the Overview
// (src/lib/pulse.ts, docs/PULSE.md): the signed-in owner's own data, every
// plan. A section that couldn't be read is null and listed in couldNotCheck,
// so one failed read never blanks the rest.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { loadPulse } from "@/lib/pulse";
import { loadPulseTrend } from "@/lib/pulseHistory";
import { checkRateLimit } from "@/lib/rateLimit";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Unauthorized" });

  const limit = await checkRateLimit(caller.ownerId, "pulse-read", { max: 300, windowSeconds: 60 * 60 });
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Too many requests. Please try again shortly." });
  }

  try {
    const [pulse, trend] = await Promise.all([
      loadPulse(supabaseAdmin, caller.ownerId),
      // Only a comparison: today's counts still answer without it.
      loadPulseTrend(supabaseAdmin, caller.ownerId).catch((err: Error) => {
        console.error("[pulse] trend could not be read:", err.message);
        return null;
      }),
    ]);
    res.setHeader("Cache-Control", "private, no-store");
    return res.status(200).json({ ...pulse, trend });
  } catch (err) {
    return respondInternalError(res, "pulse", err as Error, { publicMessage: "Could not load your summary." });
  }
}
