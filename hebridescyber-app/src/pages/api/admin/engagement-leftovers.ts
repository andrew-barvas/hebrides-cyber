// /api/admin/engagement-leftovers — what we added to the customer's systems during
// a test, and what became of it (src/lib/engagementLeftovers.ts, migration 217).
//   GET  ?engagementId=<id> → { leftovers }
//   POST { engagementId, action: "add", host, kind, what, howToRemove? } → 201 { id }
//   POST { engagementId, action: "removed", id }
//   POST { engagementId, action: "ask_customer", id, howToRemove }   admins only; tells the customer
//   POST { engagementId, action: "still_there", id }                 admins only
//   POST { engagementId, action: "delete", id }                      admins only: recorded by mistake
//
// Admins, and testers assigned to the engagement (engagementStaff.ts). Saying what
// became of one is never refused because the test has ended: the report may still
// be waiting for it. Records only: nothing here touches a customer's system.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { supabaseAdmin } from "@/lib/adminAuth";
import { logAuditEvent } from "@/lib/audit";
import { LEFTOVER_KIND_IDS, MAX_HOW, MAX_LEFTOVERS, MAX_WHAT, addLeftover, deleteLeftover, loadLeftovers, moveLeftover } from "@/lib/engagementLeftovers";
import { notifyCustomer } from "@/lib/engagementNotify";
import { wasInScope, whyNotRecordable } from "@/lib/engagementProgress";
import { failFor, requireEngagementStaff } from "@/lib/engagementStaff";
import { loadEngagement } from "@/lib/engagements";
import { isUuid } from "@/lib/exploitabilityApi";
import { normaliseScopeHost } from "@/lib/exploitability/scope/scopeGuard";
import { HOLDS_SECRET, holdsSecret } from "@/lib/secretText";
import { parseBody } from "@/lib/validate";

const engagementId = z.uuid();
const id = z.uuid();
const bodySchema = z.discriminatedUnion("action", [
  z.object({
    engagementId,
    action: z.literal("add"),
    host: z.string().trim().min(1).max(253),
    kind: z.enum(LEFTOVER_KIND_IDS),
    what: z.string().trim().min(1, "Say what was added.").max(MAX_WHAT),
    howToRemove: z.string().trim().max(MAX_HOW).default(""),
  }),
  z.object({ engagementId, action: z.literal("removed"), id }),
  z.object({ engagementId, action: z.literal("ask_customer"), id, howToRemove: z.string().trim().min(1, "Say how to remove it.").max(MAX_HOW) }),
  z.object({ engagementId, action: z.literal("still_there"), id }),
  z.object({ engagementId, action: z.literal("delete"), id }),
]);
const DONE = { removed: "engagement_leftover.removed", ask_customer: "engagement_leftover.customer_asked", still_there: "engagement_leftover.still_there", delete: "engagement_leftover.deleted" } as const;
const MOVED = "That has just changed. Reload the page.";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET" && req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const staff = await requireEngagementStaff(req, "engagement-leftovers");
  if (!staff) return res.status(403).json({ error: "You can't do that on this engagement." });
  const fail = failFor(res, "admin/engagement-leftovers", staff.tester);
  const db = supabaseAdmin;
  res.setHeader("Cache-Control", "private, no-store");

  if (req.method === "GET") {
    if (!isUuid(req.query.engagementId)) return res.status(400).json({ error: "engagementId must be an engagement id" });
    const list = await loadLeftovers(db, req.query.engagementId);
    return list.ok ? res.status(200).json({ leftovers: list.data }) : fail(list.error);
  }

  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;
  const loaded = await loadEngagement(db, body.engagementId);
  if (loaded.status === "not_found") return res.status(404).json({ error: "Engagement not found." });
  if (loaded.status !== "ok") return fail(loaded.status === "error" ? loaded.error : null, "Could not load the engagement");
  const engagement = loaded.data;
  const audit = (action: string, metadata: Record<string, unknown>) =>
    logAuditEvent(db, { actorId: staff.id, ownerId: engagement.owner, action, resourceType: "engagement", resourceId: engagement.id, metadata });

  if (body.action === "add") {
    const closed = whyNotRecordable(engagement.state);
    if (closed) return res.status(409).json({ error: closed, state: engagement.state });
    if (holdsSecret(body.what, body.howToRemove)) return res.status(400).json({ error: HOLDS_SECRET });
    const host = normaliseScopeHost(body.host);
    const agreed = host ? await wasInScope(db, engagement.id, host) : ({ ok: true, data: false } as const);
    if (!agreed.ok) return fail(agreed.error);
    if (!host || !agreed.data) return res.status(400).json({ error: "That system isn't one this test covers." });
    const list = await loadLeftovers(db, engagement.id);
    if (!list.ok) return fail(list.error);
    if (list.data.length >= MAX_LEFTOVERS) return res.status(409).json({ error: `This list holds ${MAX_LEFTOVERS} at most, and it's full. Put several together in one entry.` });
    const added = await addLeftover(db, engagement, staff.id, { host, kind: body.kind, what: body.what, how_to_remove: body.howToRemove });
    if (!added.ok) return fail(added.error);
    await audit("engagement_leftover.added", { kind: body.kind, host });
    return res.status(201).json({ id: added.data });
  }

  if (body.action === "ask_customer" && holdsSecret(body.howToRemove)) return res.status(400).json({ error: HOLDS_SECRET });
  const moved =
    body.action === "removed"
      ? await moveLeftover(db, engagement.id, body.id, ["there", "asked"], "removed")
      : body.action === "ask_customer"
        ? await moveLeftover(db, engagement.id, body.id, ["there"], "asked", body.howToRemove)
        : body.action === "still_there"
          ? await moveLeftover(db, engagement.id, body.id, ["asked", "removed", "customer_removed"], "there")
          : await deleteLeftover(db, engagement.id, body.id);
  if (!moved.ok) return fail(moved.error);
  if (!moved.data) return res.status(409).json({ error: MOVED });
  await audit(DONE[body.action], { kind: moved.data });
  if (body.action === "ask_customer") {
    await notifyCustomer(db, engagement, "please remove something our test left", "Our test added something to one of your systems that we can't remove ourselves. Your engagement page says what it is, where it is and how to remove it.");
  }
  return res.status(200).json({ ok: true });
}
