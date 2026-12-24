// GET /api/asset-register — one page of the asset register
// (docs/ASSET-REGISTER.md §8.1): filters, sort, cursor and the summary strip.
//   ?account=<owner id>  a team member reading that owner's register
// Hidden (404) while ASSET_REGISTER_ENABLED is off. Every paid plan; device
// rows for the account owner only, device and kit rows on Pro and up.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { checkRateLimit } from "@/lib/rateLimit";
import { parseRegisterQuery } from "@/lib/assetRegister/filters";
import { firstQueryValue, REGISTER_READ_POLICY, resolveRegisterContext } from "@/lib/assetRegister/http";
import { listAssets } from "@/lib/assetRegister/service";

const ROUTE = "asset-register";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Unauthorized" });

  const limit = await checkRateLimit(caller.ownerId, "asset-register-read", REGISTER_READ_POLICY);
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Too many requests. Please try again shortly." });
  }

  const ctx = await resolveRegisterContext(supabaseAdmin, res, ROUTE, caller.ownerId, firstQueryValue(req.query.account));
  if (!ctx) return;

  const parsed = parseRegisterQuery(req.query);
  if (!parsed.ok) return res.status(400).json({ error: parsed.error });

  const result = await listAssets(supabaseAdmin, { ownerId: ctx.ownerId, callerId: caller.ownerId, query: parsed.query, kinds: ctx.kinds, now: new Date() });
  if (!result.ok) {
    if (result.status === 503) return res.status(503).json({ error: "The asset register isn't enabled on this server yet." });
    return respondInternalError(res, ROUTE, result.cause ?? null, { publicMessage: "Could not load your asset register." });
  }
  res.setHeader("Cache-Control", "no-store");
  return res.status(200).json({ ...result.value, role: ctx.role, kindsComplete: ctx.kindsComplete, readOnly: ctx.role === "member" || ctx.role === "auditor" });
}
