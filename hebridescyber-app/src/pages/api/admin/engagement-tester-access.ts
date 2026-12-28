// /api/admin/engagement-tester-access — who, besides admins, may work on an engagement
// (migration 172, src/lib/engagementStaff.ts).
//   GET  ?engagementId=<id> → { testers } everyone assigned, past ones too
//   POST { engagementId, action: "assign", email, endsAt, mayOpenSecrets, agreed: true }
//        again for the same person changes their date and permission
//   POST { engagementId, action: "remove", testerId } the assignment's id
// Admins only: a tester can't bring in another.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { requireAdmin, supabaseAdmin } from "@/lib/adminAuth";
import { logAuditEvent } from "@/lib/audit";
import { assignTester, listTesters, removeTester } from "@/lib/engagementTesterAccess";
import { loadEngagement } from "@/lib/engagements";
import { isUuid } from "@/lib/exploitabilityApi";
import { parseBody } from "@/lib/validate";

const engagementId = z.string().uuid();
const bodySchema = z.discriminatedUnion("action", [
  z.object({
    engagementId,
    action: z.literal("assign"),
    email: z.string().trim().min(1).max(320),
    endsAt: z.string().datetime(),
    mayOpenSecrets: z.boolean().default(false),
    agreed: z.literal(true, "Confirm the tester has signed our terms and the customer's agreement allows an outside tester."),
  }),
  z.object({ engagementId, action: z.literal("remove"), testerId: z.string().uuid() }),
]);

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const adminId = await requireAdmin(req);
  if (!adminId) return res.status(403).json({ error: "Admin access required" });
  res.setHeader("Cache-Control", "private, no-store");

  if (req.method === "GET") {
    const id = req.query.engagementId;
    if (!isUuid(id)) return res.status(400).json({ error: "engagementId must be an engagement id" });
    const testers = await listTesters(supabaseAdmin, id);
    return testers.ok ? res.status(200).json({ testers: testers.data }) : res.status(500).json({ error: testers.error.message });
  }
  if (req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }

  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;
  const loaded = await loadEngagement(supabaseAdmin, body.engagementId);
  if (loaded.status === "not_found") return res.status(404).json({ error: "Engagement not found." });
  if (loaded.status !== "ok") return res.status(500).json({ error: loaded.status === "error" ? (loaded.error.message ?? "Could not load the engagement") : "Engagements aren't available yet." });
  const engagement = loaded.data;
  const audit = (action: string, metadata: Record<string, unknown>) => logAuditEvent(supabaseAdmin, { actorId: adminId, ownerId: engagement.owner, action, resourceType: "engagement", resourceId: engagement.id, metadata });

  if (body.action === "remove") {
    const removed = await removeTester(supabaseAdmin, engagement.id, body.testerId);
    if (!removed.ok) return res.status(500).json({ error: removed.error.message });
    if (!removed.data) return res.status(409).json({ error: "That person has already been taken off." });
    await audit("engagement_tester_access.ended", { tester: removed.data.testerId });
    return res.status(200).json({ ok: true });
  }

  const r = await assignTester(supabaseAdmin, engagement, { email: body.email, endsAt: body.endsAt, mayOpenSecrets: body.mayOpenSecrets, adminId });
  if (!r.ok) return res.status(r.status).json({ error: r.error });
  await audit(r.changed ? "engagement_tester_access.changed" : "engagement_tester_access.given", { tester: r.testerId, ends_at: body.endsAt, may_open_secrets: body.mayOpenSecrets });
  return res.status(r.changed ? 200 : 201).json({ id: r.id });
}
