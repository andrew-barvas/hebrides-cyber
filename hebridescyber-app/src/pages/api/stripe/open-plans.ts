// GET /api/stripe/open-plans: which plans can be bought online now, by billing
// period, so the pricing page never offers a button that can't work. Public, and
// says only yes or no: never a price's ID.
import type { NextApiRequest, NextApiResponse } from "next";
import { checkRateLimit, getClientIp } from "@/lib/rateLimit";
import { openForCheckout } from "@/lib/stripePrices";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const limit = await checkRateLimit(getClientIp(req), "open-plans", { max: 300, windowSeconds: 60 });
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Too many requests" });
  }
  res.setHeader("Cache-Control", "public, max-age=60");
  return res.status(200).json({ plans: openForCheckout() });
}
