// /api/admin/testers — who tests, what they hold, and who is on an engagement
// (src/lib/testers.ts, migration 170).
//   GET                      → { testers }
//   GET ?engagement=<id>     → { testers, assigned } with anyone booked twice
//   POST { action: "add" | "set_active" | "add_qualification" |
//          "remove_qualification" | "assign" | "unassign", … }
// Admins only.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { requireAdmin, supabaseAdmin } from "@/lib/adminAuth";
import { logAuditEvent } from "@/lib/audit";
import { isMissingSchemaError } from "@/lib/dbErrors";
import { loadEngagement } from "@/lib/engagements";
import { isUuid } from "@/lib/exploitabilityApi";
import { assignedTesters, listTesters } from "@/lib/testers";
import { parseBody } from "@/lib/validate";

const text = z.string().trim().min(1).max(200);
const bodySchema = z.discriminatedUnion("action", [
  z.object({ action: z.literal("add"), name: text, role: text }),
  z.object({ action: z.literal("set_active"), testerId: z.uuid(), active: z.boolean() }),
  z.object({
    action: z.literal("add_qualification"),
    testerId: z.uuid(),
    title: text,
    awardedBy: text,
    reference: z.string().trim().max(200).default(""),
    expiresOn: z.iso.date().nullable().default(null),
    checkedOn: z.iso
      .date()
      .refine((d) => d <= new Date().toISOString().slice(0, 10), "can't be in the future")
      .nullable()
      .default(null),
  }),
  z.object({ action: z.literal("remove_qualification"), id: z.uuid() }),
  z.object({ action: z.literal("assign"), engagementId: z.uuid(), testerId: z.uuid() }),
  z.object({ action: z.literal("unassign"), engagementId: z.uuid(), testerId: z.uuid() }),
]);

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const adminId = await requireAdmin(req);
  if (!adminId) return res.status(403).json({ error: "Admin access required" });
  if (req.method !== "GET" && req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const db = supabaseAdmin;
  res.setHeader("Cache-Control", "private, no-store");
  const failed = (error: { code?: string; message: string }) => (isMissingSchemaError(error) ? res.status(503).json({ error: "The list of testers isn't available yet (database migration 170 pending)." }) : res.status(500).json({ error: error.message }));

  const testers = await listTesters(db);
  if (!testers.ok) return failed(testers.error);

  if (req.method === "GET") {
    if (req.query.engagement === undefined) return res.status(200).json({ testers: testers.data });
    if (!isUuid(req.query.engagement)) return res.status(404).json({ error: "Engagement not found." });
    const engagement = await loadEngagement(db, req.query.engagement);
    if (engagement.status === "not_found") return res.status(404).json({ error: "Engagement not found." });
    if (engagement.status !== "ok") return res.status(500).json({ error: "Could not load the engagement." });
    const assigned = await assignedTesters(db, engagement.data);
    return assigned.ok ? res.status(200).json({ testers: testers.data, assigned: assigned.data }) : failed(assigned.error);
  }

  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;
  const audit = (action: string, resourceId: string, metadata: Record<string, unknown> = {}) => logAuditEvent(db, { actorId: adminId, ownerId: null, action, resourceType: "tester", resourceId, metadata });

  if (body.action === "add") {
    const { data, error } = await db.from("testers").insert({ name: body.name, role: body.role, active: true, created_by: adminId }).select("id").single();
    if (error) return failed(error);
    const { id } = data as { id: string };
    await audit("tester.added", id);
    return res.status(201).json({ id });
  }
  if (body.action === "remove_qualification") {
    const { data, error } = await db.from("tester_qualifications").delete().eq("id", body.id).select("id");
    if (error) return failed(error);
    if (!data?.length) return res.status(404).json({ error: "That has already been removed." });
    await audit("tester_qualification.removed", body.id);
    return res.status(200).json({ ok: true });
  }

  const tester = testers.data.find((t) => t.id === body.testerId);
  if (!tester) return res.status(404).json({ error: "That person isn't on the list." });
  if (body.action === "set_active") {
    const { error } = await db.from("testers").update({ active: body.active }).eq("id", tester.id);
    if (error) return failed(error);
    await audit("tester.active_set", tester.id, { active: body.active });
    return res.status(200).json({ ok: true });
  }
  if (body.action === "add_qualification") {
    const { data, error } = await db
      .from("tester_qualifications")
      .insert({ tester_id: tester.id, title: body.title, awarded_by: body.awardedBy, reference: body.reference, expires_on: body.expiresOn, checked_on: body.checkedOn, created_by: adminId })
      .select("id")
      .single();
    if (error) return failed(error);
    const { id } = data as { id: string };
    await audit("tester_qualification.added", id, { checked: body.checkedOn !== null });
    return res.status(201).json({ id });
  }

  const loaded = await loadEngagement(db, body.engagementId);
  if (loaded.status === "not_found") return res.status(404).json({ error: "Engagement not found." });
  if (loaded.status !== "ok") return res.status(500).json({ error: "Could not load the engagement." });
  const engagement = loaded.data;
  const record = (action: string) => logAuditEvent(db, { actorId: adminId, ownerId: engagement.owner, action, resourceType: "engagement", resourceId: engagement.id, metadata: { tester_id: tester.id } });

  if (body.action === "unassign") {
    const { data, error } = await db.from("engagement_testers").update({ removed_at: new Date().toISOString() }).eq("engagement_id", engagement.id).eq("tester_id", tester.id).is("removed_at", null).select("id");
    if (error) return failed(error);
    if (!data?.length) return res.status(404).json({ error: "They aren't on this engagement." });
    await record("engagement_tester.removed");
    return res.status(200).json({ ok: true });
  }

  if (engagement.state === "closed" || engagement.state === "aborted") return res.status(409).json({ error: "This engagement has ended." });
  if (!tester.active) return res.status(409).json({ error: "They're marked as no longer testing. Change that first." });
  const before = await assignedTesters(db, engagement);
  if (!before.ok) return failed(before.error);
  const already = () => res.status(409).json({ error: "They're already on this engagement." });
  if (before.data.some((t) => t.testerId === tester.id)) return already();
  const { error } = await db.from("engagement_testers").insert({ engagement_id: engagement.id, owner: engagement.owner, tester_id: tester.id, assigned_by: adminId, removed_at: null });
  if (error?.code === "23505") return already();
  if (error) return failed(error);
  await record("engagement_tester.assigned");
  const after = await assignedTesters(db, engagement);
  if (!after.ok) return failed(after.error);
  return res.status(201).json({ clashes: after.data.find((t) => t.testerId === tester.id)?.clashes ?? [] });
}
