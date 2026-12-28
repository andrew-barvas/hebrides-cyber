// POST /api/engagements/{id}/abort — the stop path (docs/EXPLOITABILITY-ENGINE.md
// §10.6). The owner can always stop their own engagement, and so can an admin or a
// tester assigned to it, from any state but closed. Session only. Deliberately has no plan gate and no rate
// limit: nothing may stand in the way of a stop, including a lapsed subscription.
//
// abort_engagement() does it all in one transaction. Asking again is safe, and
// revokes anything linked since. A job the worker has already claimed is stopped by
// the watchdog (src/lib/offensiveWatchdog.ts), which re-asks the gate every
// WATCHDOG_INTERVAL_MS during an offensive run and kills its tools on a refusal
// (§13 Q5).
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { requireAdmin } from "@/lib/adminAuth";
import { requireTester } from "@/lib/engagementStaff";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { logAuditEvent } from "@/lib/audit";
import { abortEngagement, loadEngagement, sendEngagementFailure } from "@/lib/engagements";
import { isUuid } from "@/lib/exploitabilityApi";
import { alertCustomer } from "@/lib/engagementAlerts";
import { eraseSecretsAtEnd } from "@/lib/engagementHandling";
import { notifyTeam } from "@/lib/engagementNotify";
import { parseBody } from "@/lib/validate";

const ROUTE = "engagements/[id]/abort";

const bodySchema = z.object({ reason: z.string().trim().min(1).max(500).optional() });

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: "Method not allowed" });
  }

  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Unauthorized" });
  if (caller.via !== "session") return res.status(403).json({ error: "An engagement can only be stopped from a logged-in session, not with an API key." });

  const body = parseBody(bodySchema, req.body ?? {}, res);
  if (!body) return;

  const id = req.query.id;
  if (!isUuid(id)) return sendEngagementFailure(res, ROUTE, { status: "not_found" });

  const loaded = await loadEngagement(supabaseAdmin, id);
  if (loaded.status !== "ok") return sendEngagementFailure(res, ROUTE, loaded);

  // Someone else's engagement looks exactly like one that doesn't exist.
  let actorId: string | null = loaded.data.owner === caller.ownerId ? caller.ownerId : null;
  if (!actorId) actorId = await requireAdmin(req);
  // Anyone testing it can stop it too: safety comes first.
  const tester = actorId ? null : await requireTester(req, id);
  if (tester?.assignments.length) actorId = tester.id;
  if (!actorId) return sendEngagementFailure(res, ROUTE, { status: "not_found" });

  const aborted = await abortEngagement(supabaseAdmin, id, body.reason ?? null);
  if (aborted.status !== "ok") return sendEngagementFailure(res, ROUTE, aborted);
  const result = aborted.data;
  if (result.outcome === "not_found") return sendEngagementFailure(res, ROUTE, { status: "not_found" });
  if (result.outcome === "closed") return res.status(409).json({ error: "This engagement is already closed.", state: "closed" });

  for (const host of result.revokedHosts) {
    await logAuditEvent(supabaseAdmin, { actorId, ownerId: loaded.data.owner, action: "offensive_scan.revoked", resourceType: "monitored_target", resourceId: host, metadata: { owner: loaded.data.owner, engagement_id: id } });
  }
  if (result.outcome === "aborted") {
    await logAuditEvent(supabaseAdmin, {
      actorId,
      ownerId: loaded.data.owner,
      action: "engagement.aborted",
      resourceType: "engagement",
      resourceId: id,
      metadata: { from: result.from, reason: body.reason ?? null, authorisations_revoked: result.revokedHosts.length, simulations_withdrawn: result.simulationsWithdrawn },
    });
  }
  await eraseSecretsAtEnd(supabaseAdmin, loaded.data, actorId);
  const stoppedBy = actorId === loaded.data.owner ? "The customer" : tester ? "A tester" : null;
  // The stop is already done, so neither of these can hold it up or undo it.
  if (result.outcome === "aborted") {
    await Promise.all([alertCustomer(supabaseAdmin, loaded.data, "stopped"), stoppedBy && notifyTeam(loaded.data.reference, `${stoppedBy} stopped testing. Stop anything you are doing by hand`)]);
  }
  return res.status(200).json({ state: "aborted", authorisationsRevoked: result.revokedHosts.length, simulationsWithdrawn: result.simulationsWithdrawn });
}
