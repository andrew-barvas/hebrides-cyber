// /api/threats/software/<id>: one of the account's software parts lists. Yours,
// or with ?account= a team's you're on, in a role that can act.
//   POST   → { list }: check it again now
//   PATCH  { clientId } → { list }: whose client it is for, or null
//   DELETE → 204
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { rightsFor } from "@/lib/accountRights";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { planGate } from "@/lib/planAccess";
import { checkRateLimit } from "@/lib/rateLimit";
import type { SoftwarePart } from "@/lib/softwareListParse";
import { chooseListClient } from "@/lib/softwareListClients";
import { SOFTWARE_CHECK_POLICY, checkAndSave, tellOwnerNow } from "@/lib/softwareLists";
import { respondFailure, threatAccountAccess, threatBoardOpen } from "@/lib/threatWatch/http";
import { parseBody } from "@/lib/validate";

const ROUTE = "threats/software/[id]";
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const clientSchema = z.object({ clientId: z.string().uuid().nullable() });
const NOT_FOUND = { error: "That list wasn't found." };

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!threatBoardOpen(req, res, ["POST", "PATCH", "DELETE"])) return;
  const access = await threatAccountAccess(req, res, ROUTE, await authenticateApiRequest(req), "act");
  if (!access) return;
  const { callerId, ownerId } = access;
  const id = typeof req.query.id === "string" ? req.query.id : "";
  if (!UUID_RE.test(id)) return res.status(404).json(NOT_FOUND);

  if (req.method === "DELETE") {
    const { data, error } = await supabaseAdmin.from("software_lists").delete().eq("id", id).eq("owner", ownerId).select("id, name");
    if (error) return respondInternalError(res, ROUTE, error);
    const [gone] = (data ?? []) as Array<{ name: string }>;
    if (!gone) return res.status(404).json(NOT_FOUND);
    await logAuditEvent(supabaseAdmin, { actorId: callerId, ownerId, action: "software_list.deleted", resourceType: "software_list", resourceId: id, metadata: { name: gone.name } });
    return res.status(204).end();
  }

  if (req.method === "PATCH") {
    const body = parseBody(clientSchema, req.body, res);
    if (!body) return;
    if (!rightsFor(access.role).clients) return res.status(403).json({ error: "Your team role doesn't include clients. Ask the account owner." });
    // Taking one away needs no plan, so an account that has left Agency can tidy up.
    const agency = body.clientId === null ? "ok" : await planGate(supabaseAdmin, ownerId, "agency");
    if (agency === "error") return respondInternalError(res, ROUTE, { message: "plan check failed" });
    if (agency === "denied") return res.status(403).json({ error: "Clients are part of the Agency plan.", code: "plan_required" });
    const done = await chooseListClient(supabaseAdmin, ownerId, id, body.clientId);
    if (!done.ok) return respondFailure(res, ROUTE, done);
    await logAuditEvent(supabaseAdmin, { actorId: callerId, ownerId, action: "software_list.client_chosen", resourceType: "software_list", resourceId: id, metadata: { name: done.list.name, client: done.client ?? "none" } });
    return res.status(200).json({ list: done.list });
  }

  const { data, error } = await supabaseAdmin.from("software_lists").select("id, components").eq("id", id).eq("owner", ownerId).maybeSingle();
  if (error) return respondInternalError(res, ROUTE, error);
  if (!data) return res.status(404).json(NOT_FOUND);
  const limit = await checkRateLimit(callerId, "software-list-check", SOFTWARE_CHECK_POLICY);
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Too many checks. Try again later.", retryAfterSeconds: limit.retryAfterSeconds });
  }
  const checked = await checkAndSave(supabaseAdmin, { id, owner: ownerId, components: (data as { components: SoftwarePart[] }).components }, new Date(), undefined, callerId === ownerId);
  if (checked.failed) console.warn(`[${ROUTE}] check failed: ${checked.failed}`);
  if (checked.error) return respondInternalError(res, ROUTE, checked.error);
  if (!checked.row) return res.status(404).json(NOT_FOUND);
  if (callerId !== ownerId && !checked.failed) await tellOwnerNow(supabaseAdmin, { id, owner: ownerId }, checked.row);
  return res.status(200).json({ list: checked.row });
}
