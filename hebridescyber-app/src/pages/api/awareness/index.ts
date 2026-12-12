// /api/awareness — the customer's phishing awareness page (design §6.7, §6.8).
// Pro plan and above, session only; ?account=<owner id> for a team the
// caller is on (src/lib/phishing/access.ts says who may see what).
//   GET → { liveSending, account, accounts, templates, rules, assignments,
//           stats, campaigns, courses, triggers, researchNote, defaults }
// Campaigns are run by our engineers in this phase; here they're read-only.
import type { NextApiRequest, NextApiResponse } from "next";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { isMissingSchemaError } from "@/lib/dbErrors";
import { AWARENESS_NOT_READY as NOT_READY, awarenessCaller } from "@/lib/phishing/awarenessHttp";
import { CAMPAIGN_COLUMNS } from "@/lib/phishing/campaignStore";
import { liveSendingAvailable, readPhishingConfig } from "@/lib/phishing/config";
import { COURSES } from "@/lib/phishing/courses";
import { listAssignments, listRules } from "@/lib/phishing/trainingAdmin";
import { DEFAULT_RULES, TRAINING_RESEARCH_NOTE, TRIGGER_LABELS, TRIGGERS } from "@/lib/phishing/trainingRules";
import { completionStats } from "@/lib/phishing/trainingSchedule";
import { TEMPLATE_COLUMNS } from "@/lib/phishing/templateStore";

const ROUTE = "awareness";

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const access = await awarenessCaller(req, res, ROUTE, await authenticateApiRequest(req));
  if (!access) return;
  const owner = access.ownerId;
  const now = new Date();
  try {
    const [templates, campaigns] = await Promise.all([
      access.can.manageTemplates ? supabaseAdmin.from("phishing_templates").select(TEMPLATE_COLUMNS).eq("owner", owner).order("updated_at", { ascending: false }).limit(200) : Promise.resolve({ data: [], error: null }),
      supabaseAdmin.from("phishing_campaigns").select(CAMPAIGN_COLUMNS).eq("owner", owner).neq("status", "draft").order("window_start", { ascending: false }).limit(50),
    ]);
    const failed = templates.error ?? campaigns.error;
    if (failed) {
      if (isMissingSchemaError(failed)) return res.status(503).json({ error: NOT_READY });
      return respondInternalError(res, ROUTE, failed);
    }
    const rules = await listRules(supabaseAdmin, owner);
    const assignments = access.can.viewAssignments ? await listAssignments(supabaseAdmin, owner) : [];
    return res.status(200).json({
      liveSending: liveSendingAvailable(readPhishingConfig()),
      account: { ownerId: owner, isOwner: access.isOwner, role: access.teamRole, isComplianceContact: access.isComplianceContact, can: access.can },
      accounts: access.accounts,
      templates: templates.data,
      rules,
      assignments,
      stats: access.can.viewAssignments ? completionStats(assignments, now) : null,
      campaigns: campaigns.data,
      courses: COURSES.map((c) => ({ id: c.id, title: c.title, minutes: c.minutes, summary: c.summary })),
      triggers: TRIGGERS.map((t) => ({ id: t, label: TRIGGER_LABELS[t] })),
      researchNote: TRAINING_RESEARCH_NOTE,
      defaults: DEFAULT_RULES,
    });
  } catch (err) {
    if (isMissingSchemaError(err as { code?: string })) return res.status(503).json({ error: NOT_READY });
    return respondInternalError(res, ROUTE, err as { message?: string });
  }
}
