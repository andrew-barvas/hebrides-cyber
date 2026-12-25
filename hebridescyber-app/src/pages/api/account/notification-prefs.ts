// GET/PATCH /api/account/notification-prefs — E-50/E-51 notification
// preferences. Reads/updates the notify_* columns on subscriptions.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { parseBody } from "@/lib/validate";
import { isMissingSchemaError } from "@/lib/dbErrors";
import { ALERT_KINDS, readAlertsOff } from "@/lib/alertKinds";

const patchSchema = z.object({
  notify_email: z.boolean().optional(),
  notify_score_threshold: z.number().int().min(0).max(100).nullable().optional(),
  notify_severity_min: z.enum(["info", "low", "medium", "high", "critical"]).nullable().optional(),
  // Migration 079: the weekly "one thing to fix" email.
  notify_weekly_fix: z.boolean().optional(),
  // Migration 130: the alerts about the customer's own sites that are switched off.
  alerts_off: z.array(z.enum(ALERT_KINDS)).max(ALERT_KINDS.length).optional(),
});

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET" && req.method !== "PATCH") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  const auth = await authenticateApiRequest(req);
  if (!auth) return res.status(401).json({ error: "Unauthorized" });

  if (req.method === "GET") {
    const COLUMNS = "notify_email, notify_score_threshold, notify_severity_min, notify_weekly_fix";
    type Prefs = { notify_email?: boolean; notify_score_threshold?: number | null; notify_severity_min?: string | null; notify_weekly_fix?: boolean; alerts_off?: string[] };
    const read = (columns: string) => supabaseAdmin.from("subscriptions").select(columns).eq("owner", auth.ownerId).maybeSingle<Prefs>();
    let { data, error } = await read(`${COLUMNS}, alerts_off`);
    // Without migration 130 there are no switches to show; the rest still loads.
    const switches = !isMissingSchemaError(error);
    if (!switches) ({ data, error } = await read(COLUMNS));

    // Migration 027 not applied to this database yet — degrade to defaults
    // rather than 500ing the Dashboard for every paid-plan account on every load.
    if (error && !isMissingSchemaError(error)) {
      return res.status(500).json({ error: "Could not load preferences" });
    }
    return res.json({
      notify_email: data?.notify_email ?? true,
      notify_score_threshold: data?.notify_score_threshold ?? null,
      notify_severity_min: data?.notify_severity_min ?? null,
      notify_weekly_fix: data?.notify_weekly_fix ?? true,
      ...(switches && { alerts_off: readAlertsOff(data?.alerts_off) }),
    });
  }

  const parsed = parseBody(patchSchema, req.body, res);
  if (!parsed) return;

  const updates: Record<string, unknown> = {};
  if (parsed.notify_email !== undefined) updates.notify_email = parsed.notify_email;
  if (parsed.notify_score_threshold !== undefined) updates.notify_score_threshold = parsed.notify_score_threshold;
  if (parsed.notify_severity_min !== undefined) updates.notify_severity_min = parsed.notify_severity_min;
  if (parsed.notify_weekly_fix !== undefined) updates.notify_weekly_fix = parsed.notify_weekly_fix;

  if (parsed.alerts_off !== undefined) updates.alerts_off = readAlertsOff(parsed.alerts_off);

  if (Object.keys(updates).length === 0) {
    return res.status(400).json({ error: "No fields to update" });
  }

  const { data: saved, error } = await supabaseAdmin
    .from("subscriptions")
    .update(updates)
    .eq("owner", auth.ownerId)
    .select("owner");

  if (error) {
    if (isMissingSchemaError(error)) {
      return res.status(503).json({
        error: "Notification preferences aren't available on this account yet — try again shortly.",
      });
    }
    return res.status(500).json({ error: "Could not save preferences" });
  }
  if (saved?.length === 0) return res.status(409).json({ error: "There's no plan on this account to save these against." });
  return res.json({ ok: true, ...updates });
}
