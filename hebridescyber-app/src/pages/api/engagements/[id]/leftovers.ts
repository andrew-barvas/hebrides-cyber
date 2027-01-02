// /api/engagements/<id>/leftovers — what our test added to the customer's systems,
// and what became of it (src/lib/engagementLeftovers.ts, migration 217).
//   GET  → { leftovers }
//   POST { id }   the customer has removed one we asked them to
// The engagement's owner and admins, session only. Only the owner can say that
// they removed one. Works in every state, a stopped test included.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { resolveEngagementAccess } from "@/lib/engagementAccess";
import { loadLeftovers, moveLeftover } from "@/lib/engagementLeftovers";
import { notifyTeam } from "@/lib/engagementNotify";
import { parseBody } from "@/lib/validate";

const ROUTE = "engagements/[id]/leftovers";
const bodySchema = z.object({ id: z.uuid() });

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET" && req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const access = await resolveEngagementAccess(req, res, ROUTE, await authenticateApiRequest(req));
  if (!access) return;
  const { engagement, callerId, isOwner } = access;
  res.setHeader("Cache-Control", "private, no-store");

  if (req.method === "GET") {
    const list = await loadLeftovers(supabaseAdmin, engagement.id);
    return list.ok ? res.status(200).json({ leftovers: list.data }) : respondInternalError(res, ROUTE, list.error, { publicMessage: "Could not load what was added" });
  }

  if (!isOwner) return res.status(403).json({ error: "Only the customer can say they removed it." });
  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;
  const moved = await moveLeftover(supabaseAdmin, engagement.id, body.id, ["asked"], "customer_removed");
  if (!moved.ok) return respondInternalError(res, ROUTE, moved.error, { publicMessage: "Could not save that" });
  if (!moved.data) return res.status(409).json({ error: "That has just changed. Reload the page." });
  await logAuditEvent(supabaseAdmin, { actorId: callerId, ownerId: engagement.owner, action: "engagement_leftover.customer_removed", resourceType: "engagement", resourceId: engagement.id, metadata: { kind: moved.data } });
  await notifyTeam(engagement.reference, "The customer has removed something our test left. Check that it is gone");
  return res.status(200).json({ ok: true });
}
