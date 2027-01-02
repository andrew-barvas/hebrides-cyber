// An account's connections to its own monitoring systems (SIEMs).
//   GET     the connections, never with the header that signs us in to them
//   POST    adds one, after a test event has reached it. Agency and up.
//   PATCH   changes one. `activity: true` starts sending the activity log
//           (siemActivity.ts, migration 208), from that moment on. `test: true`
//           sends a test event and changes nothing else
//   DELETE  removes one
// Changing anything needs a signed-in session, as webhooks do.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { ENCRYPTION_NOT_CONFIGURED_MESSAGE, isCredentialEncryptionConfigured, sealSecrets } from "@/lib/credentialEncryption";
import { isMissingSchemaError } from "@/lib/dbErrors";
import { planGate } from "@/lib/planAccess";
import { checkRateLimit } from "@/lib/rateLimit";
import { SIEM_EVENTS, noteFailed, noteSent, validateSiemWebhook, type SiemFormat } from "@/lib/siemIntegration";
import { countWaiting } from "@/lib/siemWaiting";
import { parseBody } from "@/lib/validate";

const ROUTE = "account/siem-integration";
const MAX_CONNECTIONS = 5;
const SHOWN = "id, name, type, endpoint, format, event_types, enabled, last_sent, last_error, failing_since, activity_from, created_at";
const NOT_YET = "Monitoring system connections aren't available on this server yet (database migration 208 pending).";

const name = z.string().trim().min(1).max(100);
const endpoint = z.string().trim().min(1).max(2000);
const authHeader = z.string().trim().max(4000).nullable();
const format = z.enum(["json", "cef", "leef"]);
const eventTypes = z.array(z.enum(SIEM_EVENTS)).max(SIEM_EVENTS.length);

const createSchema = z.object({
  name: name.default("Default SIEM"),
  type: z.enum(["webhook", "syslog"]),
  endpoint,
  authHeader: authHeader.default(null),
  format: format.default("json"),
  eventTypes: eventTypes.default(["scan.completed"]),
  activity: z.boolean().default(false),
});

const updateSchema = z.object({
  id: z.string().uuid(),
  name: name.optional(),
  enabled: z.boolean().optional(),
  endpoint: endpoint.optional(),
  authHeader: authHeader.optional(),
  format: format.optional(),
  eventTypes: eventTypes.optional(),
  activity: z.boolean().optional(),
  test: z.literal(true).optional(),
});

const deleteSchema = z.object({ id: z.string().uuid() });

type Stored = { id: string; endpoint: string; auth_header: string | null; format: SiemFormat; activity_from: string | null; failing_since: string | null };

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (!["GET", "POST", "PATCH", "DELETE"].includes(req.method ?? "")) {
    res.setHeader("Allow", "GET, POST, PATCH, DELETE");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const caller = await authenticateApiRequest(req);
  if (!caller) return res.status(401).json({ error: "Missing or invalid Authorization header" });
  if (req.method !== "GET" && caller.via !== "session") {
    return res.status(403).json({ error: "Monitoring system connections can only be managed from a logged-in session, not with an API key." });
  }
  const owner = caller.ownerId;
  const failed = (error: { message: string; code?: string }) => (isMissingSchemaError(error) ? res.status(503).json({ error: NOT_YET }) : respondInternalError(res, ROUTE, error));
  const audit = (action: string, resourceId: string, metadata?: Record<string, unknown>) => logAuditEvent(supabaseAdmin, { actorId: owner, ownerId: owner, action, resourceType: "siem_integration", resourceId, ...(metadata && { metadata }) });
  /** Answers for itself when the plan doesn't include it. */
  const included = async () => {
    const gate = await planGate(supabaseAdmin, owner, "agency");
    if (gate === "error") respondInternalError(res, ROUTE, { message: "the plan couldn't be read" });
    else if (gate === "denied") res.status(403).json({ error: "Connecting a monitoring system needs the Agency plan." });
    return gate === "ok";
  };
  /** Sends a test event. Answers for itself when there have been too many. */
  const reach = async (address: string, header: string | null, as: SiemFormat) => {
    const limit = await checkRateLimit(owner, "siem-test", { max: 60, windowSeconds: 60 * 60 });
    if (limit.allowed) return validateSiemWebhook(address, header, as);
    res.setHeader("Retry-After", String(limit.retryAfterSeconds));
    res.status(429).json({ error: "Too many test events. Try again later." });
    return null;
  };

  if (req.method === "GET") {
    const { data, error } = await supabaseAdmin.from("siem_integrations").select(SHOWN).eq("owner", owner).order("created_at", { ascending: false });
    if (error) return failed(error);
    const list = (data ?? []) as unknown as Array<{ id: string }>;
    const waiting = await countWaiting(supabaseAdmin, list.map((c) => c.id));
    return res.status(200).json({ integrations: list.map((c) => ({ ...c, waiting: waiting.get(c.id) ?? null })) });
  }

  if (req.method === "POST") {
    const body = parseBody(createSchema, req.body, res);
    if (!body) return;
    // There is no syslog transport (it needs a TCP/TLS socket, which the Static
    // Web Apps functions can't open), so a saved one would deliver nothing.
    if (body.type === "syslog") return res.status(400).json({ error: "Syslog delivery is not available yet. Use type \"webhook\"." });
    if (body.eventTypes.length === 0 && !body.activity) return res.status(400).json({ error: "Choose at least one thing to send." });
    if (!(await included())) return;
    if (body.authHeader && !isCredentialEncryptionConfigured()) return res.status(503).json({ error: ENCRYPTION_NOT_CONFIGURED_MESSAGE });

    const count = await supabaseAdmin.from("siem_integrations").select("id").eq("owner", owner).limit(MAX_CONNECTIONS);
    if (count.error) return failed(count.error);
    if ((count.data ?? []).length >= MAX_CONNECTIONS) return res.status(409).json({ error: `You can have up to ${MAX_CONNECTIONS} connections. Remove one first.` });

    const reached = await reach(body.endpoint, body.authHeader, body.format);
    if (!reached) return;
    if (!reached.ok) return res.status(400).json({ error: `Webhook validation failed: ${reached.error}` });

    const row = sealSecrets(
      { owner, name: body.name, type: body.type, endpoint: body.endpoint, auth_header: body.authHeader || null, format: body.format, event_types: body.eventTypes, activity_from: body.activity ? new Date().toISOString() : null },
      ["auth_header"]
    );
    const { data, error } = await supabaseAdmin.from("siem_integrations").insert(row).select(SHOWN).single();
    if (error?.code === "23505") return res.status(409).json({ error: "You already have a connection with that name." });
    if (error) return failed(error);
    const made = data as { id: string };
    await audit("siem_integration.created", made.id, { type: body.type, endpoint: body.endpoint, activity: body.activity });
    return res.status(201).json(made);
  }

  if (req.method === "PATCH") {
    const body = parseBody(updateSchema, req.body, res);
    if (!body) return;
    const found = await supabaseAdmin.from("siem_integrations").select("id, endpoint, auth_header, format, activity_from, failing_since").eq("id", body.id).eq("owner", owner).maybeSingle();
    if (found.error) return failed(found.error);
    if (!found.data) return res.status(404).json({ error: "Connection not found" });
    const now = found.data as Stored;

    if (body.test) {
      if (!(await included())) return;
      const reached = await reach(now.endpoint, now.auth_header, now.format);
      if (!reached) return;
      try {
        await (reached.ok ? noteSent(supabaseAdmin, now.id) : noteFailed(supabaseAdmin, now, reached.error));
      } catch (err) {
        return respondInternalError(res, ROUTE, { message: (err as Error).message });
      }
      return reached.ok ? res.status(200).json({ ok: true }) : res.status(400).json({ error: `The test event wasn't accepted: ${reached.error}` });
    }

    if (body.activity === true && !now.activity_from && !(await included())) return;
    if (body.authHeader && !isCredentialEncryptionConfigured()) return res.status(503).json({ error: ENCRYPTION_NOT_CONFIGURED_MESSAGE });
    if (body.endpoint !== undefined || body.authHeader !== undefined) {
      // The saved header belongs to the saved address.
      if (body.authHeader === undefined) return res.status(400).json({ error: "Send authHeader again with a new endpoint, or null if it needs none." });
      const reached = await reach(body.endpoint ?? now.endpoint, body.authHeader, body.format ?? now.format);
      if (!reached) return;
      if (!reached.ok) return res.status(400).json({ error: `Webhook validation failed: ${reached.error}` });
    }

    const at = new Date().toISOString();
    const updates: Record<string, unknown> = { updated_at: at };
    if (body.name !== undefined) updates.name = body.name;
    if (body.enabled !== undefined) updates.enabled = body.enabled;
    if (body.endpoint !== undefined) updates.endpoint = body.endpoint;
    if (body.authHeader !== undefined) updates.auth_header = body.authHeader || null;
    // A test event has just reached it.
    if (body.authHeader !== undefined) Object.assign(updates, { last_error: null, failing_since: null });
    if (body.format !== undefined) updates.format = body.format;
    if (body.eventTypes !== undefined) updates.event_types = body.eventTypes;
    // Turning on what is already on mustn't lose its place in the log.
    if (body.activity === false || (body.activity === true && !now.activity_from)) {
      Object.assign(updates, { activity_from: body.activity ? at : null, activity_cursor: null, failing_since: null });
    }
    const saved = await supabaseAdmin.from("siem_integrations").update(sealSecrets(updates, ["auth_header"])).eq("id", body.id).eq("owner", owner).select(SHOWN).maybeSingle();
    if (saved.error?.code === "23505") return res.status(409).json({ error: "You already have a connection with that name." });
    if (saved.error) return failed(saved.error);
    if (!saved.data) return res.status(404).json({ error: "Connection not found" });
    await audit("siem_integration.updated", body.id, {
      ...(body.enabled !== undefined && { enabled: body.enabled }),
      ...(body.activity !== undefined && { activity: body.activity }),
      ...(body.eventTypes !== undefined && { events: body.eventTypes }),
      ...(body.endpoint !== undefined && { endpoint: body.endpoint }),
    });
    return res.status(200).json({ ok: true, integration: saved.data });
  }

  const body = parseBody(deleteSchema, req.body, res);
  if (!body) return;
  const { error } = await supabaseAdmin.from("siem_integrations").delete().eq("id", body.id).eq("owner", owner);
  if (error) return respondInternalError(res, ROUTE, error);
  await audit("siem_integration.deleted", body.id);
  return res.status(200).json({ ok: true });
}
