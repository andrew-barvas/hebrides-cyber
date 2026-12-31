// PUT /api/engagements/{id}/speed-limit { perSecond } — the most requests a second
// we may send to each system in this test, or null for no limit. An admin sets it
// before the test is authorised. The customer may bring one in or lower it, then or
// while the test runs, and never raise it. Session only. Like the stop (abort.ts)
// it has no plan gate and no rate limit: a customer can only narrow the test with it.
//
// set_engagement_speed_limit() (migration 193) decides which way it may move. A run
// already under way at a higher speed is halted by the watchdog
// (src/lib/offensiveWatchdog.ts). Sends nothing to any target.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { requireAdmin } from "@/lib/adminAuth";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { logAuditEvent } from "@/lib/audit";
import { notifyCustomer, notifyTeam, notifyTesters } from "@/lib/engagementNotify";
import { isEditableState, loadEngagement, sendEngagementFailure, setSpeedLimit } from "@/lib/engagements";
import { isUuid } from "@/lib/exploitabilityApi";
import { MAX_PER_SECOND, MIN_PER_SECOND } from "@/lib/speedLimit";
import { parseBody } from "@/lib/validate";

const ROUTE = "engagements/[id]/speed-limit";

const bodySchema = z.object({ perSecond: z.number().int().min(MIN_PER_SECOND).max(MAX_PER_SECOND).nullable() });

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "PUT") {
    res.setHeader("Allow", "PUT");
    return res.status(405).json({ error: "Method not allowed" });
  }

  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Unauthorized" });
  if (caller.via !== "session") return res.status(403).json({ error: "The speed limit can only be changed from a logged-in session, not with an API key." });

  const id = req.query.id;
  if (!isUuid(id)) return sendEngagementFailure(res, ROUTE, { status: "not_found" });
  const loaded = await loadEngagement(supabaseAdmin, id);
  if (loaded.status !== "ok") return sendEngagementFailure(res, ROUTE, loaded);
  const engagement = loaded.data;

  // Someone else's engagement looks exactly like one that doesn't exist.
  const isOwner = engagement.owner === caller.ownerId;
  const actorId = isOwner ? caller.ownerId : await requireAdmin(req);
  if (!actorId) return sendEngagementFailure(res, ROUTE, { status: "not_found" });

  const body = parseBody(bodySchema, req.body ?? {}, res);
  if (!body) return;

  const done = await setSpeedLimit(supabaseAdmin, id, actorId, body.perSecond);
  if (done.status !== "ok") return sendEngagementFailure(res, ROUTE, done);
  const result = done.data;
  if (result.outcome === "not_found") return sendEngagementFailure(res, ROUTE, { status: "not_found" });
  if (result.outcome === "over") return res.status(409).json({ error: "This test is over, so its speed limit can't change." });
  if (result.outcome === "not_lower") {
    return res.status(409).json({ error: isEditableState(engagement.state) ? "You can lower the speed limit here. To raise or remove it, ask us." : "Once a test is authorised, its speed limit can only be lowered.", perSecond: result.was });
  }

  if (result.outcome === "set") {
    await logAuditEvent(supabaseAdmin, { actorId, ownerId: engagement.owner, action: "engagement.speed_limit_changed", resourceType: "engagement", resourceId: id, metadata: { from: result.was, to: body.perSecond } });
    // Before then, everyone sees it when they read the terms.
    if (!isEditableState(engagement.state)) {
      const what = "the speed limit was lowered";
      await Promise.all([
        isOwner
          ? notifyTeam(engagement.reference, "The customer lowered the test's speed limit. Slow down anything you are running by hand")
          : notifyCustomer(supabaseAdmin, engagement, what, "We have lowered how fast your test may run. The new limit is on your engagement page."),
        notifyTesters(supabaseAdmin, engagement, what, "This test now has a lower speed limit. Open the test to see it, and slow down anything you are running by hand."),
      ]);
    }
  }
  return res.status(200).json({ perSecond: body.perSecond });
}
