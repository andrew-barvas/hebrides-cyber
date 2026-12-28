// POST /api/engagements/{id}/take-out { host, reason? } — takes one system out of a
// test that is already authorised, without stopping the rest. The customer can
// always do it to their own engagement, and so can an admin. Session only. Like the
// stop (abort.ts), it has no plan gate and no rate limit: it only ever narrows, and
// nothing may stand in its way.
//
// take_system_out() (migration 176) does it in one transaction. A run already under
// way that could still reach the system is halted by the watchdog
// (src/lib/offensiveWatchdog.ts). There is no way back in this engagement: putting a
// system in needs a new signature.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { requireAdmin } from "@/lib/adminAuth";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { logAuditEvent } from "@/lib/audit";
import { notifyCustomer, notifyTeam, notifyTesters } from "@/lib/engagementNotify";
import { loadEngagement, sendEngagementFailure, takeSystemOut } from "@/lib/engagements";
import { isUuid } from "@/lib/exploitabilityApi";
import { normaliseScopeHost } from "@/lib/exploitability/scope/scopeGuard";
import { parseBody } from "@/lib/validate";

const ROUTE = "engagements/[id]/take-out";

const bodySchema = z.object({ host: z.string().trim().min(1).max(253), reason: z.string().trim().min(1).max(500).optional() });

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: "Method not allowed" });
  }

  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Unauthorized" });
  if (caller.via !== "session") return res.status(403).json({ error: "A system can only be taken out from a logged-in session, not with an API key." });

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

  const host = normaliseScopeHost(body.host);
  const done = host ? await takeSystemOut(supabaseAdmin, id, host, body.reason ?? null, actorId) : ({ status: "ok", data: { outcome: "not_listed" } } as const);
  if (done.status !== "ok") return sendEngagementFailure(res, ROUTE, done);
  const result = done.data;
  if (result.outcome === "not_running") return res.status(409).json({ error: "A system can only be taken out while the test is authorised or running.", state: result.state });
  if (result.outcome === "not_listed") return res.status(404).json({ error: "That system isn't part of this test." });
  if (result.outcome !== "taken_out" && result.outcome !== "already_out") return sendEngagementFailure(res, ROUTE, { status: "not_found" });

  const counts = { authorisationsRevoked: result.authorisationsRevoked, signInsErased: result.signInsErased };
  if (result.outcome === "taken_out") {
    await logAuditEvent(supabaseAdmin, {
      actorId,
      ownerId: engagement.owner,
      action: "engagement_scope.taken_out",
      resourceType: "engagement",
      resourceId: id,
      metadata: { host, reason: body.reason ?? null, authorisations_revoked: result.authorisationsRevoked, simulations_withdrawn: result.simulationsWithdrawn, sign_ins_erased: result.signInsErased },
    });
    // It is already out, so none of these can hold it up or undo it.
    const what = "a system was taken out of the test";
    await Promise.all([
      isOwner
        ? notifyTeam(engagement.reference, "The customer took a system out of the test. Stop anything you are doing to it by hand")
        : notifyCustomer(supabaseAdmin, engagement, what, "We have taken one system out of your test. Nothing more will be tested on it, and the rest of the test carries on. Which one, and why, is on your engagement page."),
      notifyTesters(supabaseAdmin, engagement, what, "A system you may have been testing is no longer part of the test. Stop anything you are doing to it now, then open the test to see which one."),
    ]);
  }
  return res.status(200).json({ takenOut: host, ...counts });
}
