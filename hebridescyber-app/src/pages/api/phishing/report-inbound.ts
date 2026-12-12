// /api/phishing/report-inbound — the report address (design §4 step 3, §6.3).
//   POST { text } with header X-Report-Secret: <PHISHING_REPORT_INBOUND_SECRET>
//        → { recorded }
//
// Staff forward a suspicious email to the report address; the mail provider's
// inbound webhook posts the forwarded text here. Every genuine lesson link in
// it counts as that person reporting the practice email, and (while live
// sending is on) they get a short "well spotted" thank-you. Without the secret
// configured this endpoint is closed.
import { timingSafeEqual } from "node:crypto";
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { supabaseAdmin } from "@/lib/supabaseAdmin";
import { respondInternalError } from "@/lib/apiError";
import { readPhishingConfig } from "@/lib/phishing/config";
import { handleInboundReport } from "@/lib/phishing/events";
import { checkRateLimit, getClientIp } from "@/lib/rateLimit";

const schema = z.object({ text: z.string().max(2_000_000) });
// Generous for a mail provider's webhook; stops anyone guessing the secret.
const POLICY = { max: 600, windowSeconds: 3600 };

export const config = { api: { bodyParser: { sizeLimit: "2mb" } } };

function secretMatches(given: unknown, expected: string): boolean {
  if (typeof given !== "string") return false;
  const a = Buffer.from(given);
  const b = Buffer.from(expected);
  return a.length === b.length && timingSafeEqual(a, b);
}

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const limit = await checkRateLimit(getClientIp(req), "phishing-report-inbound", POLICY);
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Too many requests" });
  }
  const expected = process.env.PHISHING_REPORT_INBOUND_SECRET ?? "";
  if (expected.length < 24) return res.status(503).json({ error: "The report address isn't set up yet." });
  if (!secretMatches(req.headers["x-report-secret"], expected)) return res.status(401).json({ error: "Unauthorised" });
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "Invalid request" });
  try {
    const out = await handleInboundReport(supabaseAdmin, parsed.data.text, readPhishingConfig());
    return res.status(200).json(out);
  } catch (err) {
    return respondInternalError(res, "phishing/report-inbound", err as { message?: string });
  }
}
