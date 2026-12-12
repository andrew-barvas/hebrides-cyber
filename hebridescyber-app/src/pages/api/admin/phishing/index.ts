// /api/admin/phishing — the admin Phishing tab's overview (migration 089).
//   GET ?customer=<email or id> → { config, starters, library, customer?,
//        templates, authorizations, campaigns }
// Without a customer, only our library. Admins only (requireAdmin); admin
// routes keep raw error text on purpose (CLAUDE.md rule 31).
import type { NextApiRequest, NextApiResponse } from "next";
import { requireAdmin, supabaseAdmin } from "@/lib/adminAuth";
import { isMissingSchemaError } from "@/lib/dbErrors";
import { resolveLookoutCustomer } from "@/lib/lookoutCustomer";
import { AUTHORIZATION_COLUMNS, CAMPAIGN_COLUMNS } from "@/lib/phishing/campaignStore";
import { liveSendingAvailable, readPhishingConfig } from "@/lib/phishing/config";
import { STARTERS } from "@/lib/phishing/starters";
import { TEMPLATE_COLUMNS } from "@/lib/phishing/templateStore";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const adminId = await requireAdmin(req);
  if (!adminId) return res.status(403).json({ error: "Admin access required" });
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const config = readPhishingConfig();
  const configView = {
    enabled: config.enabled,
    liveSending: liveSendingAvailable(config),
    simulationDomains: config.simulationDomains,
    linkSigning: Boolean(config.tokenSecret),
  };

  const { data: library, error } = await supabaseAdmin.from("phishing_templates").select(TEMPLATE_COLUMNS).is("owner", null).order("updated_at", { ascending: false }).limit(200);
  if (error) {
    if (isMissingSchemaError(error)) return res.status(503).json({ error: "Migration 089 hasn't been applied yet." });
    return res.status(500).json({ error: error.message });
  }

  const input = String(req.query.customer ?? "").trim();
  if (!input) return res.status(200).json({ config: configView, starters: STARTERS, library, customer: null, templates: [], authorizations: [], campaigns: [] });

  const found = await resolveLookoutCustomer(supabaseAdmin, input);
  if (!found.ok) return res.status(found.status).json({ error: found.error });
  const owner = found.customer.id;
  const [t, a, c] = await Promise.all([
    supabaseAdmin.from("phishing_templates").select(TEMPLATE_COLUMNS).eq("owner", owner).order("updated_at", { ascending: false }).limit(200),
    supabaseAdmin.from("phishing_authorizations").select(AUTHORIZATION_COLUMNS).eq("owner", owner).order("created_at", { ascending: false }).limit(50),
    supabaseAdmin.from("phishing_campaigns").select(CAMPAIGN_COLUMNS).eq("owner", owner).order("window_start", { ascending: false }).limit(100),
  ]);
  const failed = t.error ?? a.error ?? c.error;
  if (failed) return res.status(500).json({ error: failed.message });
  return res.status(200).json({ config: configView, starters: STARTERS, library, customer: found.customer, templates: t.data, authorizations: a.data, campaigns: c.data });
}
