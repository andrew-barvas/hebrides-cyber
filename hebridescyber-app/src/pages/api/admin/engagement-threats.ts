// /api/admin/engagement-threats — what Threat Watch has open on the systems this
// engagement may test (src/lib/engagementThreats.ts), as leads to look into.
//   GET ?engagementId=<id> → { leads } worst first. A system that isn't in scope,
//       or was taken out, is never listed.
//
// Admins, and testers assigned to the engagement (engagementStaff.ts). Reads only:
// the page adds one as a draft finding through engagement-progress. Being listed
// isn't permission to test: the engagement's own rules still decide that.
import type { NextApiRequest, NextApiResponse } from "next";
import { supabaseAdmin } from "@/lib/adminAuth";
import { auditEvidenceRead } from "@/lib/engagementHandling";
import { failFor, requireEngagementStaff } from "@/lib/engagementStaff";
import { loadThreatCandidates } from "@/lib/engagementThreats";
import { loadEngagement } from "@/lib/engagements";
import { isUuid } from "@/lib/exploitabilityApi";
import { threatWatchEnabled } from "@/lib/threatWatch/config";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const staff = await requireEngagementStaff(req, "engagement-threats");
  if (!staff) return res.status(403).json({ error: "You can't do that on this engagement." });
  const id = req.query.engagementId;
  if (!isUuid(id)) return res.status(400).json({ error: "engagementId must be an engagement id" });
  if (!threatWatchEnabled()) return res.status(503).json({ error: "Threat Watch is switched off." });

  const fail = failFor(res, "admin/engagement-threats", staff.tester);
  const engagement = await loadEngagement(supabaseAdmin, id);
  if (engagement.status === "not_found") return res.status(404).json({ error: "Engagement not found." });
  if (engagement.status !== "ok") return fail(engagement.status === "error" ? engagement.error : null, "Could not load the engagement");
  const leads = await loadThreatCandidates(supabaseAdmin, engagement.data);
  if (!leads.ok) return fail(leads.error);
  await auditEvidenceRead(supabaseAdmin, staff.id, id, "threats");
  res.setHeader("Cache-Control", "private, no-store");
  return res.status(200).json({ leads: leads.data });
}
