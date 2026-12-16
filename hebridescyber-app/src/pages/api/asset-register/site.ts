// The monitored-sites card's side of the asset register
// (docs/ASSET-REGISTER.md §4.2, §7.1). Works whether or not the register's
// page is switched on, because the card is always there.
//
// PUT  /api/asset-register/site  { monitoredTargetId, criticality, environment }
//      Criticality and environment for a monitored site. The same write as the
//      register's own edit: it changes the host's asset and mirrors the value
//      onto every monitored target for that host, so both places always show
//      the same value. The account owner and team admins only (OT-84 Q4).
//      Before the register's migration it writes the monitored targets alone.
// POST /api/asset-register/site  { targetUrl }
//      After the account owner adds or removes a monitored site: brings that
//      host's register entry up to date. Best-effort; the daily reconcile job
//      catches anything this misses.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { checkRateLimit } from "@/lib/rateLimit";
import { CRITICALITIES, ENVIRONMENTS } from "@/lib/targetCriticality";
import { canEditField, resolveRegisterRole } from "@/lib/assetRegister/access";
import { REGISTER_EDIT_POLICY } from "@/lib/assetRegister/http";
import { webHostKey } from "@/lib/assetRegister/keys";
import { editAsset, findWebHostAsset } from "@/lib/assetRegister/service";
import { mirrorTargetContext, syncMonitoredHosts } from "@/lib/assetRegister/store";

const ROUTE = "asset-register/site";

const contextSchema = z
  .object({
    monitoredTargetId: z.string().uuid(),
    criticality: z.enum(CRITICALITIES),
    environment: z.enum(ENVIRONMENTS).nullable(),
  })
  .strip();

const syncSchema = z.object({ targetUrl: z.string().min(1).max(2048) }).strip();

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "PUT" && req.method !== "POST") {
    res.setHeader("Allow", "PUT, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Unauthorized" });

  const limit = await checkRateLimit(caller.ownerId, "asset-register-edit", REGISTER_EDIT_POLICY);
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Too many requests. Please try again shortly." });
  }

  if (req.method === "POST") {
    const body = syncSchema.safeParse(req.body ?? {});
    const host = body.success ? webHostKey(body.data.targetUrl) : null;
    if (!host) return res.status(400).json({ error: "Not a site address." });
    const synced = await syncMonitoredHosts(supabaseAdmin, caller.ownerId, [host]);
    return res.status(200).json({ ok: true, synced });
  }

  const body = contextSchema.safeParse(req.body ?? {});
  if (!body.success) return res.status(400).json({ error: "Choose a criticality and an environment." });

  const { data: target, error: targetError } = await supabaseAdmin
    .from("monitored_targets")
    .select("id, owner, target_url")
    .eq("id", body.data.monitoredTargetId)
    .maybeSingle();
  if (targetError) return respondInternalError(res, ROUTE, targetError);
  if (!target) return res.status(404).json({ error: "Site not found." });
  const { owner, target_url } = target as { owner: string; target_url: string };

  const role = await resolveRegisterRole(supabaseAdmin, caller.ownerId, owner);
  if (role === "error") return respondInternalError(res, ROUTE, { message: "team lookup failed" }, { status: 503 });
  if (!role) return res.status(404).json({ error: "Site not found." });
  if (!canEditField(role, "criticality")) return res.status(403).json({ error: "Only the account owner or a team admin can change this." });

  const host = webHostKey(target_url);
  if (!host) return res.status(400).json({ error: "This site's address can't be read." });
  const context = { criticality: body.data.criticality, environment: body.data.environment };

  // Make sure the host is on the register (a site added before the back-fill ran), then edit it there.
  await syncMonitoredHosts(supabaseAdmin, owner, [host]);
  const found = await findWebHostAsset(supabaseAdmin, owner, host);
  if (!found.ok) return respondInternalError(res, ROUTE, found.cause ?? null);

  if (found.value) {
    const result = await editAsset(supabaseAdmin, { ownerId: owner, actorId: caller.ownerId, id: found.value, role, edit: context, now: new Date() });
    if (!result.ok) {
      if (result.status === 400 || result.status === 403 || result.status === 404) return res.status(result.status).json({ error: result.error });
      return respondInternalError(res, ROUTE, result.cause ?? null, { publicMessage: "Couldn't save. Please try again." });
    }
    return res.status(200).json({ ok: true, ...context });
  }

  // No register yet (before its migration, or the sync failed): write the site list alone, as before.
  try {
    await mirrorTargetContext(supabaseAdmin, owner, host, context);
  } catch (err) {
    return respondInternalError(res, ROUTE, { message: (err as Error).message }, { publicMessage: "Couldn't save. Please try again." });
  }
  await logAuditEvent(supabaseAdmin, {
    actorId: caller.ownerId,
    ownerId: owner,
    action: "asset.context_changed",
    resourceType: "monitored_target",
    resourceId: body.data.monitoredTargetId,
    metadata: { field: "criticality_environment", to: context, owner },
  });
  return res.status(200).json({ ok: true, ...context });
}
