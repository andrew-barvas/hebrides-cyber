// GET /api/admin/stripe-setup → { checks }: whether Stripe is set up the way the
// site expects (src/lib/stripeSetup.ts). Changes nothing.
// POST { confirm: true } → { made, settings, problems, checks }: adds what is
// missing in Stripe (src/lib/stripeApply.ts), then checks again. `settings` are
// price IDs to save on the site, which aren't secret.
// Admins only. Neither ever shows a key.
import type { NextApiRequest, NextApiResponse } from "next";
import { requireAdmin, supabaseAdmin } from "@/lib/adminAuth";
import { logAuditEvent } from "@/lib/audit";
import { applyStripeSetup } from "@/lib/stripeApply";
import { getStripe } from "@/lib/stripeClient";
import { stripeSetup } from "@/lib/stripeSetup";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const adminId = await requireAdmin(req);
  if (!adminId) return res.status(403).json({ error: "Admin access required" });
  res.setHeader("Cache-Control", "private, no-store");
  if (req.method === "GET") return res.status(200).json({ checks: await stripeSetup(getStripe) });
  if (req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  if ((req.body as { confirm?: unknown } | undefined)?.confirm !== true) return res.status(400).json({ error: "Confirm first." });
  if (!process.env.STRIPE_SECRET_KEY) return res.status(409).json({ error: "Set STRIPE_SECRET_KEY first." });

  const done = await applyStripeSetup(getStripe());
  await logAuditEvent(supabaseAdmin, { actorId: adminId, ownerId: null, action: "admin.stripe_set_up", resourceType: "stripe", metadata: { made: done.made, settings: done.settings, problems: done.problems } });
  return res.status(200).json({ ...done, checks: await stripeSetup(getStripe, { ...process.env, ...done.settings }) });
}
