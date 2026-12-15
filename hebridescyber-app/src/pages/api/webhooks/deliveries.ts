// Webhook deliveries (docs/THREAT-WATCH.md §7.3): the queued Threat Watch
// events sent to the caller's webhooks.
//   GET  ?webhook_id=&status=pending|succeeded|dead  the last 30 days, newest first (at most 100)
//   POST { id }                                       redeliver one now (audited, rate limited)
// Session only, like webhook management itself. Only the caller's own rows.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { checkRateLimit } from "@/lib/rateLimit";
import { parseBody } from "@/lib/validate";
import { DELIVERY_RETENTION_DAYS, redeliverWebhook } from "@/lib/webhookQueue";

const ROUTE = "webhooks/deliveries";
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const STATUSES = ["pending", "delivering", "succeeded", "dead"] as const;
const redeliverSchema = z.object({ id: z.string().uuid("id must be a delivery id") });

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  if (caller.via !== "session") {
    return res.status(403).json({ error: "Webhooks can only be managed from a logged-in session, not with an API key." });
  }

  if (req.method === "GET") {
    const webhookId = typeof req.query.webhook_id === "string" && req.query.webhook_id ? req.query.webhook_id : null;
    if (webhookId && !UUID_RE.test(webhookId)) return res.status(400).json({ error: "webhook_id must be a webhook id" });
    const status = typeof req.query.status === "string" && req.query.status ? req.query.status : null;
    if (status && !(STATUSES as readonly string[]).includes(status)) return res.status(400).json({ error: `status must be one of ${STATUSES.join(", ")}` });
    const since = new Date(Date.now() - DELIVERY_RETENTION_DAYS * 24 * 60 * 60 * 1000).toISOString();
    let q = supabaseAdmin
      .from("webhook_deliveries")
      .select("id, webhook_id, event_id, event_type, status, attempt, next_attempt_at, response_code, error, duration_ms, created_at, delivered_at, redelivered_at")
      .eq("owner", caller.ownerId)
      .gte("created_at", since);
    if (webhookId) q = q.eq("webhook_id", webhookId);
    if (status) q = q.eq("status", status);
    const { data, error } = await q.order("created_at", { ascending: false }).limit(100);
    if (error) return respondInternalError(res, ROUTE, error);
    res.setHeader("Cache-Control", "private, no-store");
    return res.status(200).json({ deliveries: data ?? [] });
  }

  if (req.method === "POST") {
    const body = parseBody(redeliverSchema, req.body, res);
    if (!body) return;
    const limit = await checkRateLimit(caller.ownerId, "webhook-redeliver", { max: 30, windowSeconds: 60 * 60 });
    if (!limit.allowed) {
      res.setHeader("Retry-After", String(limit.retryAfterSeconds));
      return res.status(429).json({ error: "Too many redeliveries. Try again later." });
    }
    const result = await redeliverWebhook(supabaseAdmin, caller.ownerId, body.id);
    if (!result.ok) {
      if (result.status === 500) return respondInternalError(res, ROUTE, { message: result.error });
      return res.status(result.status).json({ error: result.error });
    }
    await logAuditEvent(supabaseAdmin, {
      actorId: caller.ownerId,
      ownerId: caller.ownerId,
      action: "webhook_delivery.redelivered",
      resourceType: "webhook_delivery",
      resourceId: body.id,
    });
    return res.status(202).json({ ok: true, status: "pending" });
  }

  res.setHeader("Allow", "GET, POST");
  return res.status(405).json({ error: "Method not allowed" });
}
