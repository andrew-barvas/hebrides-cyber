// /api/threats/portfolio/schedules — the internal all-clients report by email
// (src/lib/threatWatch/portfolioReport.ts). Agency on the caller's own plan,
// session only, behind THREAT_WATCH_ENABLED.
//   GET    → { schedules }
//   POST   { format: "pdf" | "csv", frequency, recipients } → 201 { schedule }
//   PATCH  { id, ...any of those, enabled } → { schedule }
//   DELETE { id } → 204
// Always the caller's own: it lists the accounts they can see. Recipients
// must be the caller or on their team, checked again at every send. Sent by
// the scheduled-reports job on the first run after it falls due.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondFailure, threatBoardOpen, threatPortfolioGate } from "@/lib/threatWatch/http";
import {
  createPortfolioSchedule,
  deletePortfolioSchedule,
  listPortfolioSchedules,
  portfolioScheduleCreateSchema,
  portfolioScheduleUpdateSchema,
  updatePortfolioSchedule,
} from "@/lib/threatWatch/portfolioReport";
import { parseBody } from "@/lib/validate";

const ROUTE = "threats/portfolio/schedules";
const idSchema = z.object({ id: z.string().uuid() });

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!threatBoardOpen(req, res, ["GET", "POST", "PATCH", "DELETE"])) return;
  const caller = await authenticateApiRequest(req);
  if (!(await threatPortfolioGate(res, ROUTE, caller)) || !caller) return;
  const ownerId = caller.ownerId;

  if (req.method === "POST") {
    const input = parseBody(portfolioScheduleCreateSchema, req.body, res);
    if (!input) return;
    const r = await createPortfolioSchedule(supabaseAdmin, ownerId, input);
    return r.ok ? res.status(201).json({ schedule: r.schedule }) : respondFailure(res, ROUTE, r);
  }
  if (req.method === "PATCH") {
    const body = (req.body ?? {}) as Record<string, unknown>;
    const id = idSchema.safeParse({ id: body.id });
    if (!id.success) return res.status(400).json({ error: "id is required" });
    const rest = { ...body };
    delete rest.id;
    const input = parseBody(portfolioScheduleUpdateSchema, rest, res);
    if (!input) return;
    const r = await updatePortfolioSchedule(supabaseAdmin, ownerId, id.data.id, input);
    return r.ok ? res.status(200).json({ schedule: r.schedule }) : respondFailure(res, ROUTE, r);
  }
  if (req.method === "DELETE") {
    const body = parseBody(idSchema, req.body, res);
    if (!body) return;
    const r = await deletePortfolioSchedule(supabaseAdmin, ownerId, body.id);
    return r.ok ? res.status(204).end() : respondFailure(res, ROUTE, r);
  }
  const r = await listPortfolioSchedules(supabaseAdmin, ownerId);
  if (!r.ok) return respondFailure(res, ROUTE, r);
  res.setHeader("Cache-Control", "private, no-store");
  return res.status(200).json({ schedules: r.schedules });
}
