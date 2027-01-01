// POST   /api/engagements/{id}/pause { reason? } — pause a test. The customer, an
//        admin, or a tester assigned to it.
// DELETE /api/engagements/{id}/pause?seen=<when it was paused> — restart it. Each
//        side lifts only its own pause: the customer theirs, an admin ours. A
//        tester can't: they may only ever make testing stop. `seen` is the pause
//        the page was showing, so an old page can't lift a newer one.
//
// Session only. Pausing follows the stop's rules (abort.ts): no plan gate, no rate
// limit, and never refused because of the reason sent with it. A run already under
// way is halted by the watchdog (src/lib/offensiveWatchdog.ts). Restarting extends
// nothing and authorises nothing: the gate makes every check again before a run.
import type { NextApiRequest, NextApiResponse } from "next";
import { requireAdmin } from "@/lib/adminAuth";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { logAuditEvent } from "@/lib/audit";
import { alertCustomer } from "@/lib/engagementAlerts";
import { notifyTeam, notifyTesters } from "@/lib/engagementNotify";
import { liftPause, pauseTesting, type PauseOutcome, type PauseSide } from "@/lib/engagementPause";
import { isPaused, pausesOn } from "@/lib/engagementPauseRules";
import { loadEngagement, loadTestingWindows, sendEngagementFailure, type EngagementRow } from "@/lib/engagements";
import { testingAllowedNow } from "@/lib/engagementStatus";
import { twice, whoMayStop, type Stopper } from "@/lib/engagementStop";
import { isUuid } from "@/lib/exploitabilityApi";
import { readStopReason } from "@/lib/stopReason";

const ROUTE = "engagements/[id]/pause";

/** The body is read by readStopReason, so one that can't be read never refuses the pause. */
export const config = { api: { bodyParser: false } };

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST" && req.method !== "DELETE") {
    res.setHeader("Allow", "POST, DELETE");
    return res.status(405).json({ error: "Method not allowed" });
  }

  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Unauthorized" });
  if (caller.via !== "session") return res.status(403).json({ error: "A test can only be paused or restarted from a logged-in session, not with an API key." });

  const id = req.query.id;
  if (!isUuid(id)) return sendEngagementFailure(res, ROUTE, { status: "not_found" });
  const loaded = await twice(() => loadEngagement(supabaseAdmin, id));
  if (loaded.status !== "ok") return sendEngagementFailure(res, ROUTE, loaded);
  const who = await whoMayStop(req, caller, loaded.data);
  if (!who) return sendEngagementFailure(res, ROUTE, { status: "not_found" });
  return req.method === "POST" ? pause(req, res, loaded.data, who) : restart(req, res, loaded.data, who);
}

const NOT_RUNNING = "A test can only be paused or restarted while it is authorised or running.";

async function pause(req: NextApiRequest, res: NextApiResponse, before: EngagementRow, who: Stopper) {
  const side: PauseSide = who.as === "customer" ? "customer" : "team";
  const reason = await readStopReason(req);
  // An error code means the database itself said no. In case the reason is why, the second try goes without it.
  const paused = await twice<PauseOutcome>((failed) => pauseTesting(supabaseAdmin, before.id, side, failed?.status === "error" && failed.error.code ? null : reason));
  if (paused.status !== "ok") return sendEngagementFailure(res, ROUTE, paused);
  const { outcome, engagement } = paused.data;
  if (outcome === "not_running") return res.status(409).json({ error: NOT_RUNNING, state: engagement.state });

  // A first try can work and its answer be lost: the second then finds it already paused, by this request.
  const pausedNow = outcome === "done" || (paused.retried && !before[`${side}_paused_at`]);
  if (!pausedNow && who.as === "tester") {
    // Our side had paused it already, but this person has their own reason to stop.
    await logAuditEvent(supabaseAdmin, { actorId: who.id, ownerId: before.owner, action: "engagement.paused", resourceType: "engagement", resourceId: before.id, metadata: { by: who.as, reason, already_paused: true } });
    await notifyTeam(before.reference, "A tester also asked for testing to be paused. It was paused already. Speak to them before you restart it");
  }
  if (pausedNow) {
    await logAuditEvent(supabaseAdmin, { actorId: who.id, ownerId: before.owner, action: "engagement.paused", resourceType: "engagement", resourceId: before.id, metadata: { by: who.as, reason } });
    // It is already paused, so none of these can hold it up or undo it.
    await Promise.all([
      alertCustomer(supabaseAdmin, before, "paused", `${side} ${engagement[`${side}_paused_at`]}`),
      who.as !== "admin" && notifyTeam(before.reference, `${who.as === "customer" ? "The customer" : "A tester"} paused testing. Stop anything you are doing by hand`),
      notifyTesters(supabaseAdmin, before, "testing is paused", "Stop anything you are doing by hand now. We'll tell you when testing may carry on."),
    ]);
  }
  return res.status(200).json({ pauses: pausesOn(engagement) });
}

async function restart(req: NextApiRequest, res: NextApiResponse, before: EngagementRow, who: Stopper) {
  if (who.as === "tester") return res.status(403).json({ error: "Only the customer or an admin can restart a test." });
  // An admin testing their own account is both.
  const sides: PauseSide[] = who.as === "admin" ? ["team"] : (await requireAdmin(req)) ? ["customer", "team"] : ["customer"];
  const seen = req.query.seen;
  if (seen !== undefined && (typeof seen !== "string" || Number.isNaN(Date.parse(seen)))) return res.status(400).json({ error: "seen must be the time the test was paused" });
  let engagement = before;
  let lifted = false;
  for (const side of sides) {
    // Someone who lifts both sides names neither.
    const done = await liftPause(supabaseAdmin, before.id, side, sides.length === 1 ? seen : undefined);
    if (done.status !== "ok") return sendEngagementFailure(res, ROUTE, done);
    if (done.data.outcome === "not_running") return res.status(409).json({ error: NOT_RUNNING, state: done.data.engagement.state });
    engagement = done.data.engagement;
    if (done.data.outcome === "done") lifted = true;
  }

  const left = pausesOn(engagement);
  if (!lifted) {
    if (sides.some((side) => left.some((p) => p.by === side))) return res.status(409).json({ error: "The pause has changed since you opened this page. Reload it, read why testing is paused, then decide.", pauses: left });
    if (left.length === 0) return res.status(200).json({ pauses: left, testingNow: await testingNow(engagement) });
    return res.status(409).json({ error: left[0].by === "customer" ? "The customer paused this test, so only they can restart it." : "We paused this test, so only we can restart it. Send us a message if you want to know more.", pauses: left });
  }

  await logAuditEvent(supabaseAdmin, { actorId: who.id, ownerId: before.owner, action: "engagement.restarted", resourceType: "engagement", resourceId: before.id, metadata: { by: who.as, still_paused_by: left.map((p) => p.by) } });
  if (!isPaused(engagement)) {
    await Promise.all([
      alertCustomer(supabaseAdmin, before, "restarted", new Date().toISOString()),
      who.as === "customer" && notifyTeam(before.reference, "The customer restarted testing"),
      notifyTesters(supabaseAdmin, before, "testing may carry on", "The pause has been lifted. Open the test to check it may run at this time before you start."),
    ]);
  }
  return res.status(200).json({ pauses: left, testingNow: await testingNow(engagement) });
}

/** Lifting a pause may not be enough: the dates still apply. Null when that can't be read. */
async function testingNow(engagement: EngagementRow) {
  const windows = await loadTestingWindows(supabaseAdmin, engagement.id);
  return windows.status === "ok" ? testingAllowedNow(engagement, windows.data, new Date()) : null;
}
