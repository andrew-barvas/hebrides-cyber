// GET /api/asset-register — one page of the asset register
// (docs/ASSET-REGISTER.md §8.1): filters, sort, cursor and the summary strip.
//   ?account=<owner id>  a team member reading that owner's register
//   ?format=csv          every matching asset as a file (§8.4), not one page
// Hidden (404) while ASSET_REGISTER_ENABLED is off. Every paid plan; device
// rows for the account owner only, device and kit rows on Pro and up.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { assetsToCsv, loadAllAssets } from "@/lib/assetRegister/csv";
import { checkRateLimit } from "@/lib/rateLimit";
import { parseRegisterQuery } from "@/lib/assetRegister/filters";
import { firstQueryValue, REGISTER_EXPORT_POLICY, REGISTER_READ_POLICY, resolveRegisterContext } from "@/lib/assetRegister/http";
import { listAssets } from "@/lib/assetRegister/service";

const ROUTE = "asset-register";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Unauthorized" });

  const format = firstQueryValue(req.query.format);
  if (format !== undefined && format !== "json" && format !== "csv") return res.status(400).json({ error: "format must be json or csv." });
  const csv = format === "csv";

  const limit = await checkRateLimit(caller.ownerId, csv ? "asset-register-export" : "asset-register-read", csv ? REGISTER_EXPORT_POLICY : REGISTER_READ_POLICY);
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Too many requests. Please try again shortly." });
  }

  const ctx = await resolveRegisterContext(supabaseAdmin, res, ROUTE, caller.ownerId, firstQueryValue(req.query.account));
  if (!ctx) return;

  const parsed = parseRegisterQuery(req.query);
  if (!parsed.ok) return res.status(400).json({ error: parsed.error });

  const input = { ownerId: ctx.ownerId, callerId: caller.ownerId, query: parsed.query, kinds: ctx.kinds, now: new Date() };
  if (csv) {
    // A file has no place for the page's "some kinds aren't shown" warning.
    if (!ctx.kindsComplete) return res.status(503).json({ error: "We couldn't check your plan for devices and office kit, so the list would be incomplete. Please try again shortly." });
    const all = await loadAllAssets(supabaseAdmin, input);
    if (!all.ok) {
      if (all.status === 400) return res.status(400).json({ error: all.error });
      if (all.status === 503) return res.status(503).json({ error: "The asset register isn't enabled on this server yet." });
      return respondInternalError(res, ROUTE, all.cause ?? null, { publicMessage: "Could not export your asset register." });
    }
    // The filters and the count, never the rows or the words searched for.
    const filters = Object.keys(parsed.query).filter((k) => !["account", "sort", "cursor"].includes(k) && parsed.query[k as keyof typeof parsed.query] !== undefined);
    await logAuditEvent(supabaseAdmin, { actorId: caller.ownerId, ownerId: ctx.ownerId, action: "asset.exported", resourceType: "asset", metadata: { count: all.value.length, filters } });
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Content-Type", "text/csv; charset=utf-8");
    res.setHeader("Content-Disposition", 'attachment; filename="asset-register.csv"');
    return res.status(200).send(assetsToCsv(all.value));
  }

  const result = await listAssets(supabaseAdmin, input);
  if (!result.ok) {
    if (result.status === 503) return res.status(503).json({ error: "The asset register isn't enabled on this server yet." });
    return respondInternalError(res, ROUTE, result.cause ?? null, { publicMessage: "Could not load your asset register." });
  }
  res.setHeader("Cache-Control", "no-store");
  return res.status(200).json({ ...result.value, role: ctx.role, kindsComplete: ctx.kindsComplete, readOnly: ctx.role === "member" || ctx.role === "auditor" });
}
