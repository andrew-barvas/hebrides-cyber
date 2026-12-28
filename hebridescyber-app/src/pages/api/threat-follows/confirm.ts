// POST /api/threat-follows/confirm { token } starts the emails someone asked
// for. The token is from the link we emailed. Answers with what is followed.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { respondInternalError } from "@/lib/apiError";
import { checkRateLimit, getClientIp } from "@/lib/rateLimit";
import { supabaseAdmin } from "@/lib/supabaseAdmin";
import { confirmFollow } from "@/lib/threatWatch/threatFollows";
import { describeSearch } from "@/lib/threatWatch/threatSearchText";
import { parseBody } from "@/lib/validate";

const bodySchema = z.object({ token: z.string().uuid() }).strict();

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const limit = await checkRateLimit(getClientIp(req), "threat-follow-link", { max: 60, windowSeconds: 3600 });
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Too many requests. Try again later." });
  }
  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;
  try {
    const query = await confirmFollow(supabaseAdmin, body.token);
    if (!query) return res.status(404).json({ error: "This link has expired or was stopped. Ask again from the threats page." });
    return res.status(200).json({ following: describeSearch(query), href: `/threats${query}` });
  } catch (err) {
    return respondInternalError(res, "threat-follows/confirm", err as Error, { publicMessage: "That didn't go through. Try again." });
  }
}
