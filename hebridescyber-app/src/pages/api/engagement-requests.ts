// /api/engagement-requests — a customer asks us to run an Exploit engagement.
//   GET  → { enabled, requests } the caller's own
//   POST { action: "send", organisation, systems, goal, timing? }
//   POST { action: "cancel", requestId } while it is still open
// Session only. Behind EXPLOIT_REQUESTS_ENABLED, off by default. A request can't
// start or authorise anything: an admin books it or declines it.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { MAX_REQUESTS_A_DAY, MAX_SYSTEMS, listRequests, moveRequest, requestsEnabled } from "@/lib/engagementRequests";
import { notifyTeam } from "@/lib/engagementNotify";
import { normaliseScopeHost } from "@/lib/exploitability/scope/scopeGuard";
import { holdsSecret } from "@/lib/secretText";
import { parseBody } from "@/lib/validate";

const ROUTE = "engagement-requests";
const bodySchema = z.discriminatedUnion("action", [
  z.object({
    action: z.literal("send"),
    organisation: z.string().trim().min(1).max(200),
    systems: z.array(z.string().trim().min(1).max(253)).min(1).max(MAX_SYSTEMS),
    goal: z.string().trim().min(1).max(2000),
    timing: z.string().trim().max(500).default(""),
  }),
  z.object({ action: z.literal("cancel"), requestId: z.string().uuid() }),
]);

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET" && req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Unauthorized" });
  if (caller.via !== "session") return res.status(403).json({ error: "A test can only be asked for from a logged-in session, not with an API key." });
  const owner = caller.ownerId;
  const enabled = requestsEnabled();
  res.setHeader("Cache-Control", "private, no-store");
  // Nothing to read while it's off, so a deploy ahead of its migration still answers.
  if (!enabled) return req.method === "GET" ? res.status(200).json({ enabled, requests: [] }) : res.status(404).json({ error: "Requests aren't open yet." });

  const mine = await listRequests(supabaseAdmin, { owner });
  if (!mine.ok) return respondInternalError(res, ROUTE, mine.error, { publicMessage: "Could not load your requests" });
  if (req.method === "GET") return res.status(200).json({ enabled, requests: mine.data.map(({ owner: _owner, ...r }) => r) });

  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;
  if (body.action === "cancel") {
    const moved = await moveRequest(supabaseAdmin, body.requestId, "open", { status: "cancelled", answered_at: new Date().toISOString() }, owner);
    if (!moved.ok) return respondInternalError(res, ROUTE, moved.error, { publicMessage: "Could not cancel it" });
    if (!moved.data) return res.status(409).json({ error: "That request has already been answered or cancelled." });
    await logAuditEvent(supabaseAdmin, { actorId: owner, ownerId: owner, action: "engagement_request.cancelled", resourceType: "engagement_request", resourceId: body.requestId, metadata: {} });
    return res.status(200).json({ ok: true });
  }

  if (holdsSecret(body.organisation, body.goal, body.timing)) return res.status(400).json({ error: "That looks like it has a password, key or token in it. Take it out: we don't need one to answer you." });
  const systems: string[] = [];
  for (const raw of body.systems) {
    // People paste whole addresses, and only the system name matters here.
    const host = normaliseScopeHost(raw.replace(/^https?:\/\//i, "").split("/")[0]);
    if (!host) return res.status(400).json({ error: `"${raw}" isn't a web address we can read. Use one like shop.example.com.` });
    if (!systems.includes(host)) systems.push(host);
  }
  const dayAgo = Date.now() - 86_400_000;
  if (mine.data.some((r) => r.status === "open")) return res.status(409).json({ error: "You already have a request waiting for our answer." });
  if (mine.data.filter((r) => Date.parse(r.created_at) > dayAgo).length >= MAX_REQUESTS_A_DAY) return res.status(429).json({ error: "That's enough requests for today. Try again tomorrow, or email us." });

  const { data, error } = await supabaseAdmin.from("engagement_requests").insert({ owner, status: "open", organisation: body.organisation, systems, goal: body.goal, timing: body.timing, answer: "", engagement_id: null }).select("id").single();
  if (error?.code === "23505") return res.status(409).json({ error: "You already have a request waiting for our answer." });
  if (error || !data) return respondInternalError(res, ROUTE, error, { publicMessage: "Could not send your request" });
  const { id } = data as { id: string };
  await logAuditEvent(supabaseAdmin, { actorId: owner, ownerId: owner, action: "engagement_request.sent", resourceType: "engagement_request", resourceId: id, metadata: { systems: systems.length } });
  await notifyTeam("request", "A customer has asked for a test");
  return res.status(201).json({ id });
}
