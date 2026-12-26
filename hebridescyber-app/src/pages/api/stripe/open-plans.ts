// GET /api/stripe/open-plans: which plans can be bought online now, by billing
// period, so the pricing page never offers a button that can't work. Public, and
// says only yes or no: never a price's ID.
import type { NextApiRequest, NextApiResponse } from "next";
import { openForCheckout } from "@/lib/stripePrices";

export default function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  res.setHeader("Cache-Control", "public, max-age=60");
  return res.status(200).json({ plans: openForCheckout() });
}
