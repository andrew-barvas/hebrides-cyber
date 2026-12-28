// /api/engagements/<id>/messages — a private conversation with the testing team,
// and what the customer has been alerted to (migration 114).
//   GET  → { messages, findings, alerts, chatAlerts, closed }: `findings` are the
//          confirmed ones a message can be about, or null when they couldn't be read
//   POST { action: "send", body, findingId? } | { action: "read", upTo }: the last one shown
//   POST { action: "chat_alerts", on } the customer's own choice
// The engagement's owner and admins, session only. An admin writes as the team,
// and each time one opens it is audited (resolveEngagementAccess).
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent } from "@/lib/audit";
import { isMissingSchemaError } from "@/lib/dbErrors";
import { resolveEngagementAccess } from "@/lib/engagementAccess";
import { listAlerts } from "@/lib/engagementAlerts";
import { evidenceDeleteDate } from "@/lib/engagementHandling";
import { MAX_MESSAGES, MESSAGE_CHARS, addMessage, listMessages, markRead, type EngagementMessage } from "@/lib/engagementMessages";
import { notifyCustomer, notifyTeam } from "@/lib/engagementNotify";
import { HOLDS_SECRET, holdsSecret } from "@/lib/secretText";
import { parseBody } from "@/lib/validate";
import { loadTestFindings } from "@/lib/workList";

const ROUTE = "engagements/[id]/messages";
const bodySchema = z.discriminatedUnion("action", [
  z.object({ action: z.literal("send"), body: z.string().trim().min(1).max(MESSAGE_CHARS), findingId: z.uuid().optional() }),
  z.object({ action: z.literal("read"), upTo: z.string().datetime({ offset: true }) }),
  z.object({ action: z.literal("chat_alerts"), on: z.boolean() }),
]);

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET" && req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const access = await resolveEngagementAccess(req, res, ROUTE, await authenticateApiRequest(req));
  if (!access) return;
  const { engagement, callerId, isOwner } = access;
  const fail = (error: { message: string }, publicMessage: string) => respondInternalError(res, ROUTE, error, { publicMessage });
  const audit = (action: string, metadata: Record<string, unknown>) => logAuditEvent(supabaseAdmin, { actorId: callerId, ownerId: engagement.owner, action, resourceType: "engagement", resourceId: engagement.id, metadata });
  res.setHeader("Cache-Control", "private, no-store");

  // Messages go with the evidence, so nothing new is taken once that date has
  // come: it would be deleted the same night.
  const closed = (days: number) => {
    const date = evidenceDeleteDate(engagement, days, new Date());
    return date !== null && Date.parse(date) <= Date.now();
  };
  const settings = await supabaseAdmin.from("engagements").select("chat_alerts, evidence_retention_days").eq("id", engagement.id).maybeSingle();
  if (settings.error || !settings.data) return fail(settings.error ?? { message: "no engagement row" }, "Could not load the messages");
  const { chat_alerts: chatAlerts, evidence_retention_days: days } = settings.data as { chat_alerts: boolean; evidence_retention_days: number };

  // Only what the customer has been shown, for our side too, so neither can name a draft.
  const shown = async () => (await loadTestFindings(supabaseAdmin, engagement.owner)).filter((f) => f.engagementId === engagement.id);

  if (req.method === "GET") {
    const [messages, alerts, findings] = await Promise.all([
      listMessages(supabaseAdmin, engagement.id),
      listAlerts(supabaseAdmin, engagement.id),
      // The conversation still opens without them.
      shown().catch((e: Error) => (console.error("[engagement-messages] findings could not be read:", e.message), null)),
    ]);
    if (!messages.ok) return fail(messages.error, "Could not load the messages");
    if (!alerts.ok) return fail(alerts.error, "Could not load the messages");
    const about = (m: EngagementMessage) => (m.about_host ? (findings?.find((f) => f.host === m.about_host && f.check_id === m.about_check_id)?.id ?? null) : null);
    return res.status(200).json({
      messages: messages.data.map((m) => ({ id: m.id, from_team: m.from_team, body: m.body, created_at: m.created_at, read_at: m.read_at, finding_id: about(m), about_gone: Boolean(findings && m.about_host && !about(m)) })),
      findings: findings?.map((f) => ({ id: f.id, title: f.title, host: f.host })) ?? null,
      alerts: alerts.data,
      chatAlerts,
      closed: closed(days),
    });
  }

  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;
  if (body.action === "read") {
    const read = await markRead(supabaseAdmin, engagement.id, !isOwner, body.upTo);
    return read.ok ? res.status(200).json({ ok: true }) : fail(read.error, "Could not mark them as read");
  }
  if (body.action === "chat_alerts") {
    if (!isOwner) return res.status(403).json({ error: "Only the customer can choose this." });
    const { error } = await supabaseAdmin.from("engagements").update({ chat_alerts: body.on }).eq("id", engagement.id);
    if (error) return fail(error, "Could not save your choice");
    await audit("engagement_alert.chat_set", { on: body.on });
    return res.status(200).json({ ok: true });
  }

  if (closed(days)) return res.status(409).json({ error: "This conversation is closed. Please email us instead." });
  if (holdsSecret(body.body)) return res.status(400).json({ error: HOLDS_SECRET });
  const before = await listMessages(supabaseAdmin, engagement.id);
  if (!before.ok) return fail(before.error, "Could not send your message");
  if (before.data.length >= MAX_MESSAGES) return res.status(409).json({ error: "This conversation is full. Please email us instead." });
  let about: { host: string; check_id: string } | undefined;
  if (body.findingId) {
    try {
      about = (await shown()).find((f) => f.id === body.findingId);
    } catch (e) {
      return fail(e as Error, "Could not send your message");
    }
    if (!about) return res.status(400).json({ error: "That finding has changed. Reload and choose again." });
  }
  const sent = await addMessage(supabaseAdmin, { engagementId: engagement.id, owner: engagement.owner, author: callerId, fromTeam: !isOwner, body: body.body, about });
  if (!sent.ok && about && isMissingSchemaError(sent.error)) return res.status(503).json({ error: "Asking about one finding isn't available yet. Send it as an ordinary message." });
  if (!sent.ok) return fail(sent.error, "Could not send your message");
  await audit("engagement_message.sent", { message_id: sent.data, from_team: !isOwner, ...(about ? { about_a_finding: true } : {}) });
  // One email until it is read, however many messages follow.
  if (!before.data.some((m) => m.from_team === !isOwner && !m.read_at)) {
    if (isOwner) await notifyTeam(engagement.reference, "The customer sent a message");
    else await notifyCustomer(supabaseAdmin, engagement, "you have a message", "The testing team sent you a message. It's on your engagement page.");
  }
  return res.status(201).json({ id: sent.data });
}
