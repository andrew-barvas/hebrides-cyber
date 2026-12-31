// /api/threats/alert-routes — the account's Threat Watch alert routing
// (docs/THREAT-WATCH.md §8.2, §8.4, §6.2: account owner only).
//   GET → { routing, defaults, extra_recipients, escalate_first_hours,
//           escalate_second_hours, change_alerts, email_responsible, team, plan }
//   PUT { channels?, extra_recipients?, escalate_first_hours?, escalate_second_hours?, change_alerts?, email_responsible? }
// No row means the defaults. A channel the plan doesn't include is shown but
// never sent (§14). Session only; every paid plan.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { isMissingSchemaError } from "@/lib/dbErrors";
import { planGate } from "@/lib/planAccess";
import { DEFAULT_ESCALATE_FIRST_HOURS, DEFAULT_ESCALATE_SECOND_HOURS, DEFAULT_ROUTING, planChannels, resolveRouting, routingOverridesSchema } from "@/lib/threatWatch/alertRouting";
import { threatWatchEnabled } from "@/lib/threatWatch/config";
import { parseBody } from "@/lib/validate";

const ROUTE = "threats/alert-routes";

const putSchema = z
  .object({
    channels: routingOverridesSchema.optional(),
    extra_recipients: z.array(z.string().uuid()).max(20).optional(),
    escalate_first_hours: z.number().int().min(1).max(720).optional(),
    escalate_second_hours: z.number().int().min(2).max(2160).optional(),
    change_alerts: z.boolean().optional(),
    email_responsible: z.boolean().optional(),
  })
  .strict();

type RouteRow = { channels: unknown; extra_recipients: string[] | null; escalate_first_hours: number; escalate_second_hours: number; change_alerts: boolean; email_responsible: boolean };

async function teamOf(ownerId: string): Promise<Array<{ user_id: string; email: string | null; role: string }> | null> {
  const { data: team, error } = await supabaseAdmin.from("teams").select("id").eq("owner_id", ownerId).maybeSingle();
  if (error) return null;
  if (!team) return [];
  const { data: members, error: mErr } = await supabaseAdmin.from("team_members").select("user_id, role").eq("team_id", (team as { id: string }).id);
  if (mErr) return null;
  const list = (members ?? []) as Array<{ user_id: string; role: string }>;
  if (list.length === 0) return [];
  const { data: users, error: uErr } = await supabaseAdmin.from("users").select("id, email").in("id", list.map((m) => m.user_id));
  if (uErr) return null;
  const emailOf = new Map(((users ?? []) as Array<{ id: string; email: string | null }>).map((u) => [u.id, u.email]));
  return list.map((m) => ({ user_id: m.user_id, email: emailOf.get(m.user_id) ?? null, role: m.role }));
}

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!threatWatchEnabled()) return res.status(404).json({ error: "Not found" });
  if (req.method !== "GET" && req.method !== "PUT") {
    res.setHeader("Allow", "GET, PUT");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  if (caller.via !== "session") return res.status(403).json({ error: "Alert routes can only be changed from a logged-in session." });
  const ownerId = caller.ownerId;

  const [basic, pro, agency] = await Promise.all([planGate(supabaseAdmin, ownerId, "basic"), planGate(supabaseAdmin, ownerId, "pro"), planGate(supabaseAdmin, ownerId, "agency")]);
  if (basic === "error" || pro === "error" || agency === "error") {
    return respondInternalError(res, ROUTE, { message: "plan lookup failed" }, { publicMessage: "Could not check your plan. Try again." });
  }
  if (basic === "denied") return res.status(403).json({ error: "Threat Watch alerts are on every paid plan.", code: "plan_required" });
  const plan = planChannels({ paid: true, pro: pro === "ok", agency: agency === "ok" });

  if (req.method === "PUT") {
    const body = parseBody(putSchema, req.body, res);
    if (!body) return;
    const { data: current, error: readError } = await supabaseAdmin.from("threat_alert_routes").select("channels, extra_recipients, escalate_first_hours, escalate_second_hours, change_alerts, email_responsible").eq("owner", ownerId).maybeSingle();
    if (readError) {
      if (isMissingSchemaError(readError)) return res.status(503).json({ error: "Alert routes aren't available yet." });
      return respondInternalError(res, ROUTE, readError);
    }
    const row = current as RouteRow | null;
    const first = body.escalate_first_hours ?? row?.escalate_first_hours ?? DEFAULT_ESCALATE_FIRST_HOURS;
    const second = body.escalate_second_hours ?? row?.escalate_second_hours ?? DEFAULT_ESCALATE_SECOND_HOURS;
    if (second <= first) return res.status(400).json({ error: "The second escalation must come after the first." });
    const extra = body.extra_recipients ? [...new Set(body.extra_recipients)] : (row?.extra_recipients ?? []);
    if (body.extra_recipients) {
      const team = await teamOf(ownerId);
      if (team === null) return respondInternalError(res, ROUTE, { message: "team lookup failed" });
      const members = new Set(team.map((m) => m.user_id));
      if (extra.some((id) => !members.has(id))) return res.status(400).json({ error: "Extra recipients must be members of your team.", code: "invalid_recipient" });
    }
    const channels = body.channels ?? routingOverridesSchema.safeParse(row?.channels ?? {}).data ?? {};
    const changeAlerts = body.change_alerts ?? row?.change_alerts ?? true;
    const emailResponsible = body.email_responsible ?? row?.email_responsible ?? false;
    const { error } = await supabaseAdmin.from("threat_alert_routes").upsert(
      { owner: ownerId, channels, extra_recipients: extra, escalate_first_hours: first, escalate_second_hours: second, change_alerts: changeAlerts, email_responsible: emailResponsible, updated_at: new Date().toISOString(), updated_by: ownerId },
      { onConflict: "owner" }
    );
    if (error) return respondInternalError(res, ROUTE, error);
    await logAuditEvent(supabaseAdmin, {
      actorId: ownerId,
      ownerId,
      action: "threat_alert_route.updated",
      resourceType: "threat_alert_route",
      resourceId: ownerId,
      metadata: { channels, extra_recipients: extra.length, escalate_first_hours: first, escalate_second_hours: second, change_alerts: changeAlerts, email_responsible: emailResponsible },
    });
  }

  const { data, error } = await supabaseAdmin.from("threat_alert_routes").select("channels, extra_recipients, escalate_first_hours, escalate_second_hours, change_alerts, email_responsible").eq("owner", ownerId).maybeSingle();
  if (error) {
    if (isMissingSchemaError(error)) return res.status(503).json({ error: "Alert routes aren't available yet." });
    return respondInternalError(res, ROUTE, error);
  }
  const team = await teamOf(ownerId);
  if (team === null) return respondInternalError(res, ROUTE, { message: "team lookup failed" });
  const row = data as RouteRow | null;
  res.setHeader("Cache-Control", "private, no-store");
  return res.status(200).json({
    routing: resolveRouting(row?.channels ?? null),
    defaults: DEFAULT_ROUTING,
    extra_recipients: row?.extra_recipients ?? [],
    escalate_first_hours: row?.escalate_first_hours ?? DEFAULT_ESCALATE_FIRST_HOURS,
    escalate_second_hours: row?.escalate_second_hours ?? DEFAULT_ESCALATE_SECOND_HOURS,
    change_alerts: row?.change_alerts ?? true,
    email_responsible: row?.email_responsible ?? false,
    team,
    plan,
  });
}
