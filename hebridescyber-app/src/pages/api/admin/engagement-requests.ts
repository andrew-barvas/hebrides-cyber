// /api/admin/engagement-requests — customers' requests for an Exploit engagement.
//   GET  → { requests } open ones, oldest first, with the account's email
//   POST { requestId, action: "book", reference, scanProfile }
//        makes a `booked` engagement and adds the systems whose domain the customer
//        has already proved. → { engagementId, notAdded: [host] }
//   POST { requestId, action: "decline", reason } the customer sees the reason
// Admins only. Booking starts nothing: every later step has its own checks.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { requireAdmin, supabaseAdmin } from "@/lib/adminAuth";
import { logAuditEvent } from "@/lib/audit";
import { notifyOwner } from "@/lib/engagementNotify";
import { listRequests, moveRequest } from "@/lib/engagementRequests";
import { applyScopeChanges } from "@/lib/engagements";
import { customerEmails } from "@/lib/lookoutCustomer";
import { HOLDS_SECRET, holdsSecret } from "@/lib/secretText";
import { parseBody } from "@/lib/validate";
import { recordNotice } from "@/lib/notices";

const requestId = z.string().uuid();
const bodySchema = z.discriminatedUnion("action", [
  z.object({ requestId, action: z.literal("book"), reference: z.string().trim().min(1).max(200), scanProfile: z.enum(["safe", "exposure", "offensive"]).default("exposure") }),
  z.object({ requestId, action: z.literal("decline"), reason: z.string().trim().min(1).max(1000) }),
]);
const GONE = "That request has already been answered or cancelled. Reload the list.";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const adminId = await requireAdmin(req);
  if (!adminId) return res.status(403).json({ error: "Admin access required" });
  res.setHeader("Cache-Control", "private, no-store");

  if (req.method === "GET") {
    const open = await listRequests(supabaseAdmin, { status: "open" });
    if (!open.ok) return res.status(500).json({ error: open.error.message });
    const emails = await customerEmails(supabaseAdmin, open.data.map((r) => r.owner));
    return res.status(200).json({ requests: open.data.map((r) => ({ ...r, owner_email: emails.get(r.owner) ?? null })) });
  }
  if (req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;
  const now = new Date().toISOString();
  const answered = { answered_at: now, answered_by: adminId };
  const audit = (ownerId: string, action: string, metadata: Record<string, unknown>) => logAuditEvent(supabaseAdmin, { actorId: adminId, ownerId, action, resourceType: "engagement_request", resourceId: body.requestId, metadata });

  if (body.action === "decline") {
    if (holdsSecret(body.reason)) return res.status(400).json({ error: HOLDS_SECRET });
    const moved = await moveRequest(supabaseAdmin, body.requestId, "open", { ...answered, status: "declined", answer: body.reason });
    if (!moved.ok) return res.status(500).json({ error: moved.error.message });
    if (!moved.data) return res.status(409).json({ error: GONE });
    await audit(moved.data.owner, "engagement_request.declined", {});
    await recordNotice(supabaseAdmin, { owner: moved.data.owner, kind: "engagement", title: "We've answered your request for a test", path: "/dashboard/engagements" });
    await notifyOwner(supabaseAdmin, moved.data.owner, "Your testing request", "We've answered your request for a test. Our answer is on your testing page.", "/dashboard/engagements");
    return res.status(200).json({ ok: true });
  }

  // Claimed first, so two admins can't both book it. Handed back if booking fails.
  const claimed = await moveRequest(supabaseAdmin, body.requestId, "open", { ...answered, status: "booked" });
  if (!claimed.ok) return res.status(500).json({ error: claimed.error.message });
  if (!claimed.data) return res.status(409).json({ error: GONE });
  const { owner, organisation, systems } = claimed.data;
  const { data, error } = await supabaseAdmin.from("engagements").insert({ owner, reference: body.reference, scan_profile: body.scanProfile, customer_name: organisation, created_by: adminId }).select("id").single();
  if (error || !data) {
    const back = await moveRequest(supabaseAdmin, body.requestId, "booked", { status: "open", answered_at: null, answered_by: null });
    const stuck = !back.ok || !back.data ? " The request couldn't be reopened either, so book it by hand." : "";
    if (error?.code === "23505") return res.status(409).json({ error: `This account already has an engagement with that reference.${stuck}` });
    return res.status(500).json({ error: `${error?.message ?? "Could not book the engagement"}${stuck}` });
  }
  const { id } = data as { id: string };
  const linked = await moveRequest(supabaseAdmin, body.requestId, "booked", { engagement_id: id });
  if (!linked.ok) console.error("[engagement-requests] could not link the engagement:", linked.error.message);
  await logAuditEvent(supabaseAdmin, { actorId: adminId, ownerId: owner, action: "engagement.created", resourceType: "engagement", resourceId: id, metadata: { reference: body.reference, owner, request_id: body.requestId } });
  await audit(owner, "engagement_request.booked", { engagement_id: id });
  // The engagement exists from here, so a problem adding systems is reported, not failed.
  const scope = await applyScopeChanges(supabaseAdmin, { id, owner }, adminId, { add: systems.map((host) => ({ host, included: true })), remove: [] });
  const added = scope.status === "ok" ? scope.data.added.map((a) => a.host) : [];
  await recordNotice(supabaseAdmin, { owner, kind: "engagement", title: "We've accepted your request for a test", path: "/dashboard/engagements" });
  await notifyOwner(supabaseAdmin, owner, "Your testing request", "We've accepted your request for a test. Nothing is tested yet: the next steps are on your testing page.", "/dashboard/engagements");
  return res.status(201).json({ engagementId: id, notAdded: systems.filter((s) => !added.includes(s)) });
}
