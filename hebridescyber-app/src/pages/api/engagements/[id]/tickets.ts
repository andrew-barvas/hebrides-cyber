// /api/engagements/<id>/tickets — tickets that follow this test's findings in the
// customer's own tracker (migration 201, src/lib/engagementTickets.ts).
//   GET → { on, tracker, toMake, tickets, canChange }
//   PUT { on: true, making } | { on: false }: `making` is how many tickets they were
//       told turning it on creates. If that has changed we say so and do nothing
// The engagement's owner, and admins to look only. Session only.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { resolveEngagementAccess } from "@/lib/engagementAccess";
import { followTestTicketsNow, loadTestTickets, setAutoTickets, type TestTickets } from "@/lib/engagementTickets";
import { checkRateLimit } from "@/lib/rateLimit";
import { parseBody } from "@/lib/validate";

const ROUTE = "engagements/[id]/tickets";
const bodySchema = z.discriminatedUnion("on", [z.object({ on: z.literal(true), making: z.number().int().min(0) }), z.object({ on: z.literal(false) })]);

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET" && req.method !== "PUT") {
    res.setHeader("Allow", "GET, PUT");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const access = await resolveEngagementAccess(req, res, ROUTE, await authenticateApiRequest(req));
  if (!access) return;
  const { engagement, callerId, isOwner } = access;
  const fail = (error: { message: string }, publicMessage: string) => respondInternalError(res, ROUTE, error, { publicMessage });
  res.setHeader("Cache-Control", "private, no-store");
  const load = async (): Promise<TestTickets | Error> => loadTestTickets(supabaseAdmin, engagement).catch((e: Error) => e);

  if (req.method === "PUT") {
    if (!isOwner) return res.status(403).json({ error: "Only the customer can choose this." });
    const limit = await checkRateLimit(callerId, "engagement-tickets", { max: 20, windowSeconds: 60 * 60 });
    if (!limit.allowed) {
      res.setHeader("Retry-After", String(limit.retryAfterSeconds));
      return res.status(429).json({ error: "Too many requests. Please try again shortly." });
    }
    const body = parseBody(bodySchema, req.body, res);
    if (!body) return;
    if (body.on) {
      const before = await load();
      if (before instanceof Error) return fail(before, "Could not save your choice");
      if (!before.tracker) return res.status(409).json({ error: "Connect a ticket tracker under Integrations first." });
      if (before.toMake !== body.making) return res.status(409).json({ error: "The number of findings has changed. Check it and choose again.", toMake: before.toMake });
    }
    const saved = await setAutoTickets(supabaseAdmin, engagement, body.on);
    if (!saved.ok) return fail(saved.error, "Could not save your choice");
    await logAuditEvent(supabaseAdmin, { actorId: callerId, ownerId: engagement.owner, action: "engagement.auto_tickets_set", resourceType: "engagement", resourceId: engagement.id, metadata: { on: body.on, ...(body.on ? { making: body.making } : {}) } });
    if (body.on) await followTestTicketsNow(supabaseAdmin, engagement.id, "make");
  }

  const view = await load();
  if (view instanceof Error) return fail(view, req.method === "PUT" ? "Your choice is saved, but we couldn't load the tickets. Reload the page." : "Could not load the tickets");
  return res.status(200).json({ ...view, canChange: isOwner });
}
