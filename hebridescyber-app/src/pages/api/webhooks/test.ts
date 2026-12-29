// POST /api/webhooks/test { id } sends a test event to one of the caller's
// webhooks and says whether it was accepted. If the webhook had been switched
// off after 20 failures, a test that gets through turns it back on.
// Session only, like webhook management itself.
import type { NextApiRequest, NextApiResponse } from "next";
import { randomUUID } from "node:crypto";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { planGate } from "@/lib/planAccess";
import { checkRateLimit } from "@/lib/rateLimit";
import { parseBody } from "@/lib/validate";
import { chatKind } from "@/lib/webhookChat";
import { deliveryHeaders, eventIdFor } from "@/lib/webhookQueue";
import { sendWebhook } from "@/lib/webhookSend";

const ROUTE = "webhooks/test";
const bodySchema = z.object({ id: z.string().uuid("id must be a webhook id") });

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  if (caller.via !== "session") {
    return res.status(403).json({ error: "Webhooks can only be managed from a logged-in session, not with an API key." });
  }
  const parsed = parseBody(bodySchema, req.body, res);
  if (!parsed) return;

  const limit = await checkRateLimit(caller.ownerId, "webhook-test", { max: 20, windowSeconds: 60 * 60 });
  if (!limit.allowed) {
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    return res.status(429).json({ error: "Too many test messages. Try again later." });
  }

  const { data, error } = await supabaseAdmin.from("webhooks").select("id, url, secret, disabled_at").eq("id", parsed.id).eq("owner", caller.ownerId).maybeSingle();
  if (error) return respondInternalError(res, ROUTE, error);
  if (!data) return res.status(404).json({ error: "Webhook not found" });
  const hook = data as { id: string; url: string; secret: string; disabled_at: string | null };

  if (chatKind(hook.url)) {
    const gate = await planGate(supabaseAdmin, caller.ownerId, "pro");
    if (gate === "error") return respondInternalError(res, ROUTE, { message: "could not read the plan" });
    if (gate === "denied") return res.status(403).json({ error: "Slack and Microsoft Teams alerts need the Pro or Agency plan.", code: "plan_required" });
  }

  const now = new Date();
  const deliveryId = randomUUID();
  const eventId = eventIdFor(`webhook.test:${deliveryId}`);
  const body = JSON.stringify({ id: eventId, event: "webhook.test", created_at: now.toISOString(), sent_at: now.toISOString(), data: {} });
  const result = await sendWebhook(hook.url, deliveryHeaders({ id: deliveryId, event_id: eventId, event_type: "webhook.test" }, hook.secret, body, Math.floor(now.getTime() / 1000)), body);

  // A failed test says why, but doesn't count towards switching the webhook off.
  const patch = result.ok
    ? { failure_count: 0, last_success_at: now.toISOString(), last_error: null, disabled_at: null }
    : { last_failure_at: now.toISOString(), last_error: result.error };
  const saved = await supabaseAdmin.from("webhooks").update(patch).eq("id", hook.id).eq("owner", caller.ownerId);
  if (saved.error) return respondInternalError(res, ROUTE, saved.error);

  if (!result.ok) return res.status(502).json({ error: `The test wasn't accepted (${result.error}). Check the link, or create a new one.` });
  const turnedOn = hook.disabled_at !== null;
  if (turnedOn) {
    await logAuditEvent(supabaseAdmin, { actorId: caller.ownerId, ownerId: caller.ownerId, action: "webhook.turned_on", resourceType: "webhook", resourceId: hook.id });
  }
  return res.status(200).json({ ok: true, turned_on: turnedOn });
}
