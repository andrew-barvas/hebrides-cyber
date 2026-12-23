// /api/threats/report/schedules — scheduled Threat Watch reports
// (docs/THREAT-WATCH.md §3.8, src/lib/threatWatch/threatReportSchedule.ts).
//   GET    → { schedules }
//   POST   { view_id, sections, format, frequency, recipients } → 201 { schedule }
//   PATCH  { id, ...any of those, enabled } → { schedule }
//   DELETE { id } → 204
//   ?account=<owner id> for a team's
// Reading: anyone on the account. Changing: the owner, a team admin or a
// developer. Recipients must be the account owner or on its team. Pro and up,
// session only. Sent by the scheduled-reports job on GitHub's schedule: on the
// first run after one falls due, not at an exact time.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondFailure, threatAccountAccess, threatBoardOpen } from "@/lib/threatWatch/http";
import { createThreatSchedule, deleteThreatSchedule, listThreatSchedules, scheduleCreateSchema, scheduleUpdateSchema, updateThreatSchedule } from "@/lib/threatWatch/threatReportSchedule";
import { parseBody } from "@/lib/validate";

const ROUTE = "threats/report/schedules";
const idSchema = z.object({ id: z.string().uuid() });

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!threatBoardOpen(req, res, ["GET", "POST", "PATCH", "DELETE"])) return;
  const caller = await authenticateApiRequest(req);
  const access = await threatAccountAccess(req, res, ROUTE, caller, req.method === "GET" ? "view" : "act");
  if (!access) return;
  const who = { ownerId: access.ownerId, callerId: access.callerId };

  if (req.method === "POST") {
    const input = parseBody(scheduleCreateSchema, req.body, res);
    if (!input) return;
    const r = await createThreatSchedule(supabaseAdmin, { ...who, input });
    return r.ok ? res.status(201).json({ schedule: r.schedule }) : respondFailure(res, ROUTE, r);
  }
  if (req.method === "PATCH") {
    const body = (req.body ?? {}) as Record<string, unknown>;
    const id = idSchema.safeParse({ id: body.id });
    if (!id.success) return res.status(400).json({ error: "id is required" });
    const rest = { ...body };
    delete rest.id;
    const input = parseBody(scheduleUpdateSchema, rest, res);
    if (!input) return;
    const r = await updateThreatSchedule(supabaseAdmin, { ...who, id: id.data.id, input });
    return r.ok ? res.status(200).json({ schedule: r.schedule }) : respondFailure(res, ROUTE, r);
  }
  if (req.method === "DELETE") {
    const body = parseBody(idSchema, req.body, res);
    if (!body) return;
    const r = await deleteThreatSchedule(supabaseAdmin, { ...who, id: body.id });
    return r.ok ? res.status(204).end() : respondFailure(res, ROUTE, r);
  }
  const r = await listThreatSchedules(supabaseAdmin, access.ownerId, access.callerId);
  if (!r.ok) return respondFailure(res, ROUTE, r);
  res.setHeader("Cache-Control", "private, no-store");
  return res.status(200).json({ schedules: r.schedules });
}
