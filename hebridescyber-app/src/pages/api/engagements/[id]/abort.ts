// POST /api/engagements/{id}/abort — the stop path (docs/EXPLOITABILITY-ENGINE.md
// §10.6). The owner can always stop their own engagement, and so can an admin or a
// tester assigned to it, from any state but closed. Session only. Deliberately has no plan gate and no rate
// limit, and never refuses because of the reason sent with it: nothing may stand
// in the way of a stop. A read or write that fails is tried once more.
//
// abort_engagement() does it all in one transaction. Asking again is safe, and
// revokes anything linked since. A job the worker has already claimed is stopped by
// the watchdog (src/lib/offensiveWatchdog.ts), which re-asks the gate every
// WATCHDOG_INTERVAL_MS during an offensive run and kills its tools on a refusal
// (§13 Q5).
import type { NextApiRequest, NextApiResponse } from "next";
import { requireAdmin } from "@/lib/adminAuth";
import { requireTester } from "@/lib/engagementStaff";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { logAuditEvent } from "@/lib/audit";
import { abortEngagement, loadEngagement, sendEngagementFailure, type EngagementResult, type AbortOutcome } from "@/lib/engagements";
import { isUuid } from "@/lib/exploitabilityApi";
import { alertCustomer } from "@/lib/engagementAlerts";
import { eraseSecretsAtEnd } from "@/lib/engagementHandling";
import { notifyTeam } from "@/lib/engagementNotify";
import { readStopReason } from "@/lib/stopReason";

const ROUTE = "engagements/[id]/abort";

/** The body is read by readStopReason, so one that can't be read never refuses the stop. */
export const config = { api: { bodyParser: false } };

/** One more try when a read or write fails: a passing fault mustn't leave testing running. */
async function twice<T>(go: (previous: EngagementResult<T> | null) => Promise<EngagementResult<T>>): Promise<EngagementResult<T> & { retried: boolean }> {
  const attempt = (previous: EngagementResult<T> | null) => go(previous).catch((e: Error): EngagementResult<T> => ({ status: "error", error: { message: e.message } }));
  const first = await attempt(null);
  if (first.status === "ok" || first.status === "not_found") return { ...first, retried: false };
  return { ...(await attempt(first)), retried: true };
}

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: "Method not allowed" });
  }

  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Unauthorized" });
  if (caller.via !== "session") return res.status(403).json({ error: "An engagement can only be stopped from a logged-in session, not with an API key." });

  const id = req.query.id;
  if (!isUuid(id)) return sendEngagementFailure(res, ROUTE, { status: "not_found" });

  const loaded = await twice(() => loadEngagement(supabaseAdmin, id));
  if (loaded.status !== "ok") return sendEngagementFailure(res, ROUTE, loaded);

  // Someone else's engagement looks exactly like one that doesn't exist.
  let actorId: string | null = loaded.data.owner === caller.ownerId ? caller.ownerId : null;
  if (!actorId) actorId = await requireAdmin(req);
  // Anyone testing it can stop it too: safety comes first.
  const tester = actorId ? null : await requireTester(req, id);
  if (tester?.assignments.length) actorId = tester.id;
  if (!actorId) return sendEngagementFailure(res, ROUTE, { status: "not_found" });

  const reason = await readStopReason(req);
  // An error code means the database itself said no. In case the reason is why, the second try goes without it.
  const aborted = await twice<AbortOutcome>((failed) => abortEngagement(supabaseAdmin, id, failed?.status === "error" && failed.error.code ? null : reason));
  if (aborted.status !== "ok") return sendEngagementFailure(res, ROUTE, aborted);
  const result = aborted.data;
  if (result.outcome === "not_found") return sendEngagementFailure(res, ROUTE, { status: "not_found" });
  if (result.outcome === "closed") return res.status(409).json({ error: "This engagement is already closed.", state: "closed" });

  // A first try can work and its answer be lost: the second then finds it already stopped, by this request.
  const stoppedNow = result.outcome === "aborted" || (aborted.retried && loaded.data.state !== "aborted");

  for (const host of result.revokedHosts) {
    await logAuditEvent(supabaseAdmin, { actorId, ownerId: loaded.data.owner, action: "offensive_scan.revoked", resourceType: "monitored_target", resourceId: host, metadata: { owner: loaded.data.owner, engagement_id: id } });
  }
  if (stoppedNow) {
    await logAuditEvent(supabaseAdmin, {
      actorId,
      ownerId: loaded.data.owner,
      action: "engagement.aborted",
      resourceType: "engagement",
      resourceId: id,
      metadata: { from: result.outcome === "aborted" ? result.from : loaded.data.state, reason, authorisations_revoked: result.revokedHosts.length, simulations_withdrawn: result.simulationsWithdrawn },
    });
  }
  await eraseSecretsAtEnd(supabaseAdmin, loaded.data, actorId);
  const stoppedBy = actorId === loaded.data.owner ? "The customer" : tester ? "A tester" : null;
  // The stop is already done, so neither of these can hold it up or undo it.
  if (stoppedNow) {
    await Promise.all([alertCustomer(supabaseAdmin, loaded.data, "stopped"), stoppedBy && notifyTeam(loaded.data.reference, `${stoppedBy} stopped testing. Stop anything you are doing by hand`)]);
  }
  return res.status(200).json({ state: "aborted", authorisationsRevoked: result.revokedHosts.length, simulationsWithdrawn: result.simulationsWithdrawn });
}
