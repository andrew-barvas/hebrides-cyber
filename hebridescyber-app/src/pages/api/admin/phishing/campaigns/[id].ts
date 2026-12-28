// /api/admin/phishing/campaigns/<id> — results and controls (design §4, §6.6).
//   GET  → { campaign, results }: aggregates led by the reporting rate, the
//          trend against the previous campaign, and per-person rows (our
//          engineer only; managers get aggregates, ⚑ D6)
//   POST { action: "schedule" | "pause" | "resume" | "cancel" }
//          scheduling needs live sending (PHISHING_ENABLED + a simulation domain)
//   POST { action: "mark_reported", recipientId } — a report forwarded to our
//          engineer, recorded by hand
// Admins only. Audited: phishing_campaign.<scheduled|paused|resumed|cancelled>,
// phishing_event.reported.
import type { NextApiRequest, NextApiResponse } from "next";
import { requireAdmin, supabaseAdmin } from "@/lib/adminAuth";
import { logAuditEvent } from "@/lib/audit";
import { CAMPAIGN_COLUMNS, changeCampaignStatus, loadCampaignResults, type CampaignRow } from "@/lib/phishing/campaignStore";
import { readPhishingConfig } from "@/lib/phishing/config";
import { recordReport } from "@/lib/phishing/events";
import { campaignActionSchema, UUID_RE } from "@/lib/phishing/http";
import { parseBody } from "@/lib/validate";

const PAST: Record<string, string> = { schedule: "scheduled", pause: "paused", resume: "resumed", cancel: "cancelled" };

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const adminId = await requireAdmin(req);
  if (!adminId) return res.status(403).json({ error: "Admin access required" });
  const id = String(req.query.id ?? "");
  if (!UUID_RE.test(id)) return res.status(400).json({ error: "Not a campaign id" });
  const { data, error } = await supabaseAdmin.from("phishing_campaigns").select(CAMPAIGN_COLUMNS).eq("id", id).maybeSingle();
  if (error) return res.status(500).json({ error: error.message });
  if (!data) return res.status(404).json({ error: "Campaign not found" });
  const campaign = data as CampaignRow;

  if (req.method === "GET") {
    try {
      return res.status(200).json({ campaign, results: await loadCampaignResults(supabaseAdmin, campaign, { includePeople: true }) });
    } catch (err) {
      return res.status(500).json({ error: (err as Error).message });
    }
  }

  if (req.method === "POST") {
    const body = parseBody(campaignActionSchema, req.body, res);
    if (!body) return;
    const config = readPhishingConfig();
    if (body.action === "mark_reported") {
      const { data: rec } = await supabaseAdmin.from("phishing_recipients").select("id, campaign_id").eq("id", body.recipientId).maybeSingle();
      if (!rec || (rec as { campaign_id: string }).campaign_id !== id) return res.status(404).json({ error: "That person isn't in this campaign." });
      const r = await recordReport(supabaseAdmin, body.recipientId, "engineer", config);
      if (r.status === "error") return res.status(500).json({ error: "Could not record the report." });
      if (r.status === "recorded") {
        await logAuditEvent(supabaseAdmin, { actorId: adminId, ownerId: null, action: "phishing_event.reported", resourceType: "phishing_recipient", resourceId: body.recipientId, metadata: { campaign_id: id, source: "engineer", thanked: r.thanked } });
      }
      return res.status(200).json(r);
    }
    const r = await changeCampaignStatus(supabaseAdmin, campaign, body.action, config);
    if (!r.ok) return res.status(r.status).json({ error: r.error });
    await logAuditEvent(supabaseAdmin, { actorId: adminId, ownerId: campaign.owner, action: `phishing_campaign.${PAST[body.action]}`, resourceType: "phishing_campaign", resourceId: id, metadata: { owner: campaign.owner, from: campaign.status, to: r.value.status } });
    return res.status(200).json({ campaign: r.value });
  }

  res.setHeader("Allow", "GET, POST");
  return res.status(405).json({ error: "Method not allowed" });
}
