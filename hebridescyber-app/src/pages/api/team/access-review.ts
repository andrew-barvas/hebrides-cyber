// The owner's review of who has access to their account (migration 204).
//   GET    who is on the team, when they were last reviewed, and when it's next due
//   POST   { people: [{ user_id, role }] } confirms exactly the people on the
//          owner's screen; 409 when the team has changed since
//   PATCH  { every_months } 3, 6, 12, or null for no reminder
// Session only, and only for the team's owner. Who was confirmed is kept in the
// activity log; without that record the review doesn't count.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { personLine, teamPeople } from "@/lib/accessReview";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent, recordAuditEvent } from "@/lib/audit";
import { isMissingSchemaError } from "@/lib/dbErrors";
import { addMonths } from "@/lib/lookoutReportDue";
import { MAX_TEAM_MEMBERS } from "@/lib/teamInvites";
import { parseBody } from "@/lib/validate";

const ROUTE = "team/access-review";
const reviewSchema = z.object({ people: z.array(z.object({ user_id: z.string().min(1), role: z.string().min(1) })).min(1).max(MAX_TEAM_MEMBERS) }).strict();
const scheduleSchema = z.object({ every_months: z.union([z.literal(3), z.literal(6), z.literal(12), z.null()]) }).strict();
type Team = { id: string; access_reviewed_at: string | null; access_review_months: number | null; access_review_due_on: string | null };

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET" && req.method !== "POST" && req.method !== "PATCH") {
    res.setHeader("Allow", "GET, POST, PATCH");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  if (caller.via !== "session") return res.status(403).json({ error: "Teams can only be managed from a logged-in session, not with an API key." });
  const owner = caller.ownerId;

  const { data, error } = await supabaseAdmin.from("teams").select("id, access_reviewed_at, access_review_months, access_review_due_on").eq("owner_id", owner).maybeSingle();
  if (error) {
    if (isMissingSchemaError(error)) return res.status(503).json({ error: "Access reviews aren't enabled on this server yet (database migration 204 pending)." });
    return respondInternalError(res, ROUTE, error);
  }
  if (!data) return res.status(404).json({ error: "You don't have a team yet." });
  const team = data as Team;
  const event = { actorId: owner, ownerId: owner, resourceType: "team", resourceId: team.id };

  if (req.method === "PATCH") {
    const body = parseBody(scheduleSchema, req.body, res);
    if (!body) return;
    const due_on = body.every_months === null ? null : addMonths(team.access_reviewed_at ?? new Date().toISOString(), body.every_months);
    const saved = await supabaseAdmin.from("teams").update({ access_review_months: body.every_months, access_review_due_on: due_on, access_review_reminded_at: null }).eq("id", team.id);
    if (saved.error) return respondInternalError(res, ROUTE, saved.error);
    await logAuditEvent(supabaseAdmin, { ...event, action: "team.access_review_schedule", metadata: { every_months: body.every_months ?? "off" } });
    return res.status(200).json({ every_months: body.every_months, due_on });
  }

  const body = req.method === "POST" ? parseBody(reviewSchema, req.body, res) : null;
  if (req.method === "POST" && !body) return;
  let people;
  try {
    people = await teamPeople(supabaseAdmin, team.id);
  } catch (err) {
    return respondInternalError(res, ROUTE, err as Error, { publicMessage: "Could not load your team. Try again." });
  }
  if (!body) return res.status(200).json({ reviewed_at: team.access_reviewed_at, every_months: team.access_review_months, due_on: team.access_review_due_on, people });

  const seen = new Map(body.people.map((p) => [p.user_id, p.role]));
  if (body.people.length !== people.length || people.some((p) => seen.get(p.user_id) !== p.role)) {
    return res.status(409).json({ error: "The team has changed since you opened this. Check the list again." });
  }
  const reviewed_at = new Date().toISOString();
  const due_on = team.access_review_months === null ? null : addMonths(reviewed_at, team.access_review_months);
  if (!(await recordAuditEvent(supabaseAdmin, { ...event, action: "team.access_reviewed", metadata: { people: people.map(personLine) } }))) {
    return res.status(500).json({ error: "The review couldn't be recorded, so it doesn't count yet. Try again." });
  }
  const saved = await supabaseAdmin.from("teams").update({ access_reviewed_at: reviewed_at, access_review_due_on: due_on, access_review_reminded_at: null }).eq("id", team.id);
  if (saved.error) return respondInternalError(res, ROUTE, saved.error);
  return res.status(200).json({ reviewed_at, due_on });
}
