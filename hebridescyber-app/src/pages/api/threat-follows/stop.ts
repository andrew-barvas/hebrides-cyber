// POST /api/threat-follows/stop stops the emails for one thing someone follows,
// or for everything the address follows. The token is from any of our emails.
//   { token, all? }       from our page
//   ?token=...&all=1      from a mail app's own unsubscribe button, which posts
//                         a form of its own (RFC 8058). An app that opens it
//                         as a link instead is sent to our page.
// A link that was already used is fine: the emails are stopped.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { respondInternalError } from "@/lib/apiError";
import { checkRateLimit, getClientIp } from "@/lib/rateLimit";
import { supabaseAdmin } from "@/lib/supabaseAdmin";
import { stopFollow } from "@/lib/threatWatch/threatFollows";

const schema = z.object({ token: z.string().uuid(), all: z.union([z.boolean(), z.literal("1")]).optional() });

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const link = schema.safeParse(req.query);
  if (req.method === "GET" && link.success) return res.redirect(303, `/threats/follow#stop=${link.data.token}`);
  if (req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const limit = await checkRateLimit(getClientIp(req), "threat-follow-link", { max: 60, windowSeconds: 3600 });
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Too many requests. Try again later." });
  }
  const asked = schema.safeParse(req.query.token ? req.query : req.body);
  if (!asked.success) return res.status(400).json({ error: "That link isn't complete. Copy all of it from the email." });
  try {
    await stopFollow(supabaseAdmin, asked.data.token, Boolean(asked.data.all));
    return res.status(200).json({ ok: true });
  } catch (err) {
    return respondInternalError(res, "threat-follows/stop", err as Error, { publicMessage: "That didn't go through. Try again." });
  }
}
