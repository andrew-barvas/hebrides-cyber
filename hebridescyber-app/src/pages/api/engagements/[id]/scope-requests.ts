// /api/engagements/<id>/scope-requests — adding a system to a test that is already
// authorised, or putting back one that was taken out (src/lib/engagementScopeRequests.ts,
// migration 184).
//   GET  → { canAsk, choices, requests, versions }
//   POST { action: "ask", host, reason }                          customer or admin
//   POST { action: "sign", requestId, agree: true, wording }      customer
//   POST { action: "withdraw", requestId }                        customer
//   POST { action: "approve", requestId }                         an admin who didn't ask
//   POST { action: "refuse", requestId, note }                    admin
// The engagement's owner and admins, session only. The owner is always the
// customer here, even with an admin account, so they never approve their own.
// Nothing here sends traffic to any system.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { logAuditEvent } from "@/lib/audit";
import { MAX_WORDING } from "@/lib/engagementConsent";
import { resolveEngagementAccess } from "@/lib/engagementAccess";
import { notifyCustomer, notifyTeam, notifyTesters } from "@/lib/engagementNotify";
import { SCOPE_REQUEST_REFUSED, approveSystem, askForSystem, endScopeRequest, loadScopeRequest, loadScopeRequests, signForSystem } from "@/lib/engagementScopeRequests";
import { sendEngagementFailure, type EngagementResult } from "@/lib/engagements";
import { normaliseScopeHost } from "@/lib/exploitability/scope/scopeGuard";
import { planGate } from "@/lib/planAccess";
import { HOLDS_SECRET, holdsSecret } from "@/lib/secretText";
import { parseBody } from "@/lib/validate";

const ROUTE = "engagements/[id]/scope-requests";
const words = z.string().trim().min(1, "say why").max(500);
const requestId = z.uuid();
const bodySchema = z.discriminatedUnion("action", [
  z.object({ action: z.literal("ask"), host: z.string().trim().min(1).max(253), reason: words }),
  z.object({ action: z.literal("sign"), requestId, agree: z.literal(true), wording: z.string().min(1).max(MAX_WORDING) }),
  z.object({ action: z.literal("withdraw"), requestId }),
  z.object({ action: z.literal("approve"), requestId }),
  z.object({ action: z.literal("refuse"), requestId, note: words }),
]);
const CUSTOMER_ONLY: readonly string[] = ["sign", "withdraw"];
const ADMIN_ONLY: readonly string[] = ["approve", "refuse"];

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
    const loaded = await loadScopeRequests(supabaseAdmin, engagement, { id: callerId, isOwner });
    return loaded.status === "ok" ? res.status(200).json(loaded.data) : sendEngagementFailure(res, ROUTE, loaded);
  }

  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;
  if (!isOwner && CUSTOMER_ONLY.includes(body.action)) return res.status(403).json({ error: "Only the customer can do this." });
  if (isOwner && ADMIN_ONLY.includes(body.action)) return res.status(403).json({ error: "Only our team can do this." });
  if (holdsSecret(body.action === "ask" ? body.reason : body.action === "refuse" ? body.note : null)) return res.status(400).json({ error: HOLDS_SECRET });

  /** True when the step was done. Otherwise the answer has been sent. */
  const done = <T extends { ok: boolean }>(r: EngagementResult<T>): r is { status: "ok"; data: T & { ok: true } } => {
    if (r.status !== "ok") sendEngagementFailure(res, ROUTE, r);
    else if (!r.data.ok) {
      const { reason } = r.data as unknown as { reason: keyof typeof SCOPE_REQUEST_REFUSED };
      res.status(409).json({ error: SCOPE_REQUEST_REFUSED[reason], reason });
    }
    return r.status === "ok" && r.data.ok;
  };
  const audit = (action: string, metadata: Record<string, unknown>) => logAuditEvent(supabaseAdmin, { actorId: callerId, ownerId: engagement.owner, action, resourceType: "engagement", resourceId: engagement.id, metadata });

  if (body.action === "ask") {
    const host = normaliseScopeHost(body.host);
    if (!host) return res.status(400).json({ error: "Give one system by its name, such as shop.example.com, without https:// or a path." });
    if (!done(await askForSystem(supabaseAdmin, engagement, { host, reason: body.reason, by: callerId }))) return;
    await audit("engagement_scope.add_asked", { host, reason: body.reason });
    await (isOwner
      ? notifyTeam(engagement.reference, "The customer has asked for a system to be added to the test")
      : notifyCustomer(supabaseAdmin, engagement, "please read and sign", "We'd like to add one system to your test. Which one, why, and the permission for you to read and sign are on your engagement page. Nothing is tested on it unless you sign and we approve it."));
    return res.status(201).json({ ok: true });
  }

  const found = await loadScopeRequest(supabaseAdmin, engagement.id, body.requestId);
  if (found.status !== "ok") return found.status === "not_found" ? res.status(404).json({ error: "That request isn't here." }) : sendEngagementFailure(res, ROUTE, found);
  const { host } = found.data;

  if (body.action === "sign") {
    const gate = await planGate(supabaseAdmin, engagement.owner, "tier_a");
    if (gate === "error") return res.status(500).json({ error: "Could not check your plan — try again." });
    if (gate === "denied") return res.status(403).json({ error: "Authorised testing isn't part of your plan at the moment. Please contact us." });
    if (!done(await signForSystem(supabaseAdmin, engagement, found.data, callerId, body.wording))) return;
    await audit("engagement_scope.add_signed", { host });
    await notifyTeam(engagement.reference, "The customer has signed for a system to be added to the test. Someone who didn't ask for it needs to approve or refuse it");
  } else if (body.action === "approve") {
    const r = await approveSystem(supabaseAdmin, engagement, found.data, callerId);
    if (!done(r)) return;
    await audit("engagement_scope.add_approved", { host, kind: r.data.kind, version: r.data.version });
    const what = "a system was added to the test";
    // It is already in, so neither of these can hold it up or undo it.
    await Promise.all([
      notifyCustomer(supabaseAdmin, engagement, what, "We have approved the system you signed for, so it is now part of your test and may be tested at the agreed times. You can take it out again, or stop all testing, on your engagement page."),
      notifyTesters(supabaseAdmin, engagement, what, "The customer has signed for one more system and it is now part of the test. Open the test to see which one before you do anything to it."),
    ]);
  } else {
    const withdrawn = body.action === "withdraw";
    const note = body.action === "refuse" ? body.note : null;
    if (!done(await endScopeRequest(supabaseAdmin, engagement, body.requestId, callerId, { status: withdrawn ? "withdrawn" : "refused", note }))) return;
    await audit(withdrawn ? "engagement_scope.add_withdrawn" : "engagement_scope.add_refused", { host, ...(note ? { reason: note } : {}) });
    await (withdrawn
      ? notifyTeam(engagement.reference, "The customer has decided not to add a system to the test. It stays out")
      : notifyCustomer(supabaseAdmin, engagement, "a system wasn't added to your test", "We haven't added a system that was asked for. Which one, and why, is on your engagement page. Nothing is tested on it, and the rest of the test carries on."));
  }
  return res.status(200).json({ ok: true });
}
