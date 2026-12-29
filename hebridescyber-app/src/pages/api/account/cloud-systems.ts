// POST /api/account/cloud-systems { id } — looks at one connected cloud
// account now, and puts what it has open to the internet on the asset list
// (src/lib/cloudSystems). The daily job does the same for every account.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { lookAtCloudAccount } from "@/lib/cloudSystems/store";
import { planGate } from "@/lib/planAccess";
import { checkRateLimit } from "@/lib/rateLimit";
import { parseBody } from "@/lib/validate";

const bodySchema = z.object({ id: z.string().uuid() });
/** Under the host's own limit. Whatever is left then counts as not read. */
const LOOK_MS = 30_000;

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") return res.status(405).json({ error: "Method not allowed" });
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  if (caller.via !== "session") return res.status(403).json({ error: "Cloud accounts can only be managed from a logged-in session." });

  const gate = await planGate(supabaseAdmin, caller.ownerId, "agency");
  if (gate === "error") return res.status(500).json({ error: "We couldn't check your plan. Try again." });
  if (gate === "denied") return res.status(403).json({ error: "Connecting a cloud account is part of the Agency plan." });

  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;
  const limit = await checkRateLimit(caller.ownerId, "cloud-systems", { max: 12, windowSeconds: 60 * 60 });
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "You've checked your cloud accounts a lot in the last hour. Try again later." });
  }

  const outcome = await lookAtCloudAccount(supabaseAdmin, { ownerId: caller.ownerId, id: body.id }, { signal: AbortSignal.timeout(LOOK_MS) });
  if (outcome.status === "not_found") return res.status(404).json({ error: "That cloud account is no longer connected." });
  if (outcome.status === "failed") return res.status(502).json({ error: "We couldn't finish checking that account. Nothing was removed from your assets. Try again shortly." });
  return res.status(200).json(outcome);
}
