// GET /api/awareness/campaigns/{id} — a campaign's results for the customer:
// totals, trend and departments big enough that nobody is singled out. No
// per-person rows by default (design ⚑ D6).
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { awarenessCaller } from "@/lib/phishing/awarenessHttp";
import { CAMPAIGN_COLUMNS, loadCampaignResults, type CampaignRow } from "@/lib/phishing/campaignStore";
import { UUID_RE } from "@/lib/phishing/http";

const ROUTE = "awareness/campaigns/[id]";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const access = await awarenessCaller(req, res, ROUTE, await authenticateApiRequest(req), "viewResults");
  if (!access) return;
  const id = String(req.query.id ?? "");
  if (!UUID_RE.test(id)) return res.status(400).json({ error: "Not a campaign id" });
  try {
    const { data, error } = await supabaseAdmin.from("phishing_campaigns").select(CAMPAIGN_COLUMNS).eq("id", id).eq("owner", access.ownerId).maybeSingle();
    if (error) throw error;
    const campaign = data as CampaignRow | null;
    if (!campaign || campaign.status === "draft") return res.status(404).json({ error: "Campaign not found" });
    return res.status(200).json({ campaign, results: await loadCampaignResults(supabaseAdmin, campaign, { includePeople: false }) });
  } catch (err) {
    return respondInternalError(res, ROUTE, err as { message?: string });
  }
}
