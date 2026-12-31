// GET /api/admin/stripe-setup → { checks }: whether Stripe is set up the way the
// site expects (src/lib/stripeSetup.ts). Admins only. It reads Stripe's settings,
// changes nothing, and never shows a key.
import type { NextApiRequest, NextApiResponse } from "next";
import { requireAdmin } from "@/lib/adminAuth";
import { getStripe } from "@/lib/stripeClient";
import { stripeSetup } from "@/lib/stripeSetup";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!(await requireAdmin(req))) return res.status(403).json({ error: "Admin access required" });
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  res.setHeader("Cache-Control", "private, no-store");
  return res.status(200).json({ checks: await stripeSetup(getStripe) });
}
