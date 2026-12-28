// POST /api/threat-follows { email, query } asks to be emailed about part of
// the public threat list, without an account (src/lib/threatWatch/threatFollows.ts).
// Sends a link to confirm. `query` is the search part of a /threats address.
//
// Always 202 for a well-formed request, whether or not the address is known.
// Limited by caller, by address, so nobody can be flooded with confirmations,
// and in all, so this can't use up the sending allowance that alerts need.
import { createHash } from "node:crypto";
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { respondInternalError } from "@/lib/apiError";
import { checkRateLimit, getClientIp } from "@/lib/rateLimit";
import { supabaseAdmin } from "@/lib/supabaseAdmin";
import { requestFollow } from "@/lib/threatWatch/threatFollows";
import { savedQuery } from "@/lib/threatWatch/threatSearchText";
import { parseBody } from "@/lib/validate";

const DAY = 86_400;
const LIMITS = { caller: { max: 10, windowSeconds: 3600 }, address: { max: 3, windowSeconds: DAY }, all: { max: 20, windowSeconds: DAY } };
const bodySchema = z.object({ email: z.string().trim().max(254).email("Enter a valid email address."), query: z.string().max(1000), website: z.string().max(200).optional() }).strict();

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const refuse = (retryAfter: number, error: string) => {
    res.setHeader("Retry-After", String(retryAfter));
    return res.status(429).json({ error });
  };
  const caller = await checkRateLimit(getClientIp(req), "threat-follow", LIMITS.caller, { failClosed: true });
  if (!caller.allowed) return refuse(caller.retryAfterSeconds, "Too many requests. Try again later.");
  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;
  if (!savedQuery(body.query)) return res.status(400).json({ error: "Search for something or pick a filter first. A date range alone isn't enough." });
  // A field people can't see. Only a form-filling bot fills it in.
  if (body.website) return res.status(202).json({ ok: true });

  const address = await checkRateLimit(createHash("sha256").update(body.email.toLowerCase()).digest("hex"), "threat-follow-address", LIMITS.address, { failClosed: true });
  // Answered as if it had gone: anything else would tell a stranger about the address.
  if (!address.allowed) return res.status(202).json({ ok: true });
  const all = await checkRateLimit("all", "threat-follow-all", LIMITS.all, { failClosed: true });
  if (!all.allowed) return refuse(all.retryAfterSeconds, "We can't take any more requests today. Try again tomorrow, or follow by RSS.");
  try {
    if ((await requestFollow(supabaseAdmin, body.email, body.query)) === "off") return res.status(503).json({ error: "The threat list isn't available right now. Try again later." });
    return res.status(202).json({ ok: true });
  } catch (err) {
    return respondInternalError(res, "threat-follows", err as Error, { publicMessage: "That didn't go through. Try again." });
  }
}
