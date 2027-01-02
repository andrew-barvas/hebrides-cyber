// /api/admin/engagement-watch — which regular scan check keeps an eye on a test
// finding somebody wrote by hand (migration 209, src/lib/testFindingWatch.ts).
//   GET  ?engagementId=<id> → { findings, checks }: confirmed findings with no scan
//        check of their own, and the checks a scan has reported on those systems
//   POST { engagementId, findingId, checkId } connects them, or null to stop
// Admins only. Records only: no scan is started and nothing is sent to a target.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { requireAdmin, supabaseAdmin } from "@/lib/adminAuth";
import { logAuditEvent } from "@/lib/audit";
import { auditEvidenceRead } from "@/lib/engagementHandling";
import { loadEngagement } from "@/lib/engagements";
import { isUuid } from "@/lib/exploitabilityApi";
import { loadWatchChoices } from "@/lib/testFindingWatch";
import { parseBody } from "@/lib/validate";

const bodySchema = z.object({ engagementId: z.string().uuid(), findingId: z.string().uuid(), checkId: z.string().min(1).max(500).nullable() });

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const adminId = await requireAdmin(req);
  if (!adminId) return res.status(403).json({ error: "Admin access required" });
  if (req.method !== "GET" && req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const body = req.method === "POST" ? parseBody(bodySchema, req.body, res) : null;
  if (req.method === "POST" && !body) return;
  const id = body ? body.engagementId : req.query.engagementId;
  if (!isUuid(id)) return res.status(400).json({ error: "engagementId is required" });
  const loaded = await loadEngagement(supabaseAdmin, id);
  if (loaded.status === "not_found") return res.status(404).json({ error: "Engagement not found" });
  if (loaded.status !== "ok") return res.status(500).json({ error: loaded.status === "error" ? (loaded.error.message ?? "Could not load the engagement") : "Engagements aren't available yet." });
  const engagement = loaded.data;

  let choices: Awaited<ReturnType<typeof loadWatchChoices>>;
  try {
    choices = await loadWatchChoices(supabaseAdmin, engagement);
  } catch (err) {
    return res.status(500).json({ error: (err as Error).message });
  }
  res.setHeader("Cache-Control", "private, no-store");
  if (!body) {
    await auditEvidenceRead(supabaseAdmin, adminId, id, "watch");
    return res.status(200).json(choices);
  }

  const finding = choices.findings.find((f) => f.id === body.findingId);
  if (!finding) return res.status(404).json({ error: "That isn't a confirmed finding written by hand. Reload the page." });
  // Only a check that has really reported something there: one that never has can't be relied on to.
  if (body.checkId !== null && !choices.checks.some((c) => c.host === finding.host.toLowerCase() && c.check_id === body.checkId)) return res.status(400).json({ error: "No scan has reported that check on this system." });
  const { data, error } = await supabaseAdmin.from("engagement_findings").update({ watch_check_id: body.checkId }).eq("id", finding.id).eq("engagement_id", id).eq("status", "confirmed").select("id").maybeSingle();
  if (error) return res.status(500).json({ error: error.message });
  if (!data) return res.status(409).json({ error: "That finding has just changed. Reload the page." });
  await logAuditEvent(supabaseAdmin, { actorId: adminId, ownerId: engagement.owner, action: "engagement_finding.watch_set", resourceType: "engagement", resourceId: id, metadata: { finding_id: finding.id, check_id: body.checkId } });
  return res.status(200).json({ ok: true });
}
