// GET   /api/asset-register/[id] — one asset: context, provenance ("Seen by"),
//                                  what its source knows, and its history.
// PATCH /api/asset-register/[id] — a single-asset edit (docs/ASSET-REGISTER.md
//                                  §4, §10.2): criticality and environment
//                                  (mirrored onto the host's monitored
//                                  targets), internet-facing, status,
//                                  responsible person, display name, notes.
//   ?account=<owner id>  a team member working on that owner's register
// Hidden (404) while ASSET_REGISTER_ENABLED is off.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { checkRateLimit } from "@/lib/rateLimit";
import { assetEditSchema } from "@/lib/assetRegister/edit";
import { firstQueryValue, REGISTER_EDIT_POLICY, REGISTER_READ_POLICY, resolveRegisterContext } from "@/lib/assetRegister/http";
import { editAsset, loadAssetDetail } from "@/lib/assetRegister/service";

const ROUTE = "asset-register/[id]";
const idSchema = z.string().uuid();

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET" && req.method !== "PATCH") {
    res.setHeader("Allow", "GET, PATCH");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Unauthorized" });

  const isEdit = req.method === "PATCH";
  const limit = await checkRateLimit(caller.ownerId, isEdit ? "asset-register-edit" : "asset-register-read", isEdit ? REGISTER_EDIT_POLICY : REGISTER_READ_POLICY);
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Too many requests. Please try again shortly." });
  }

  const id = idSchema.safeParse(firstQueryValue(req.query.id));
  if (!id.success) return res.status(400).json({ error: "Not an asset id." });

  const ctx = await resolveRegisterContext(supabaseAdmin, res, ROUTE, caller.ownerId, firstQueryValue(req.query.account));
  if (!ctx) return;
  const now = new Date();

  if (!isEdit) {
    const detail = await loadAssetDetail(supabaseAdmin, { ownerId: ctx.ownerId, id: id.data, role: ctx.role, kinds: ctx.kinds, now });
    if (!detail.ok) {
      if (detail.status === 404) return res.status(404).json({ error: detail.error });
      if (detail.status === 503) return res.status(503).json({ error: "The asset register isn't enabled on this server yet." });
      return respondInternalError(res, ROUTE, detail.cause ?? null, { publicMessage: "Could not load this asset." });
    }
    res.setHeader("Cache-Control", "no-store");
    return res.status(200).json({ ...detail.value, role: ctx.role });
  }

  const body = assetEditSchema.safeParse(req.body ?? {});
  if (!body.success) {
    const issue = body.error.issues[0];
    return res.status(400).json({ error: `${issue?.path.join(".") || "body"}: ${issue?.message ?? "invalid"}` });
  }
  const result = await editAsset(supabaseAdmin, { ownerId: ctx.ownerId, actorId: caller.ownerId, id: id.data, role: ctx.role, edit: body.data, now });
  if (!result.ok) {
    if (result.status === 400 || result.status === 403 || result.status === 404) return res.status(result.status).json({ error: result.error });
    if (result.error === "mirror") {
      return respondInternalError(res, ROUTE, result.cause ?? null, { publicMessage: "Saved on the register, but your monitored sites list didn't update. Please save again." });
    }
    return respondInternalError(res, ROUTE, result.cause ?? null, { publicMessage: "Could not save this change." });
  }
  return res.status(200).json({ ok: true, changed: result.value.changed });
}
