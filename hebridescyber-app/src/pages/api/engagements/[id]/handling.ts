// /api/engagements/<id>/handling — sign-in details for the test, secrets we found,
// and how long evidence is kept (migration 113).
//   GET  → { secrets, canAdd, hosts, evidence, approval }: never a username or value
//   POST { action: "add", host, label, username?, secret } hands one over
//   POST { action: "open", secretId } shows one *we found*, so it can be changed.
//        What the customer handed over is never shown back
//   POST { action: "erase", secretId }
// The engagement's owner only for changes, session only. Values are sealed before
// they are stored and erased when the engagement ends. Every opening is audited
// before it happens: one that can't be recorded is refused.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { authenticateApiRequest, supabaseAdmin } from "@/lib/apiAuth";
import { respondInternalError } from "@/lib/apiError";
import { logAuditEvent, recordAuditEvent, type AuditEvent } from "@/lib/audit";
import { ENCRYPTION_NOT_CONFIGURED_MESSAGE, isCredentialEncryptionConfigured } from "@/lib/credentialEncryption";
import { resolveEngagementAccess } from "@/lib/engagementAccess";
import { MAX_SECRETS, OPENING_NOT_RECORDED, addSecret, detailsEditors, endedAt, eraseSecrets, evidenceDeleteDate, listSecrets, loadHandling, openSecret } from "@/lib/engagementHandling";
import { holdsSecret } from "@/lib/secretText";
import { parseBody } from "@/lib/validate";

const ROUTE = "engagements/[id]/handling";
const secretId = z.string().uuid();
const bodySchema = z.discriminatedUnion("action", [
  z.object({ action: z.literal("add"), host: z.string().trim().min(1).max(253), label: z.string().trim().min(1).max(200), username: z.string().trim().max(300).default(""), secret: z.string().min(1).max(5000) }),
  z.object({ action: z.literal("open"), secretId }),
  z.object({ action: z.literal("erase"), secretId }),
]);

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method !== "GET" && req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const access = await resolveEngagementAccess(req, res, ROUTE, await authenticateApiRequest(req));
  if (!access) return;
  const { engagement, callerId } = access;
  const now = new Date();
  const ended = endedAt(engagement, now) !== null;
  res.setHeader("Cache-Control", "private, no-store");

  const scope = await supabaseAdmin.from("engagement_scope_hosts").select("host").eq("engagement_id", engagement.id).eq("included", true).is("removed_at", null).order("host", { ascending: true });
  if (scope.error) return respondInternalError(res, ROUTE, scope.error, { publicMessage: "Could not load the engagement" });
  const hosts = ((scope.data ?? []) as Array<{ host: string }>).map((h) => h.host);
  const listed = await listSecrets(supabaseAdmin, engagement.id);
  if (!listed.ok) return respondInternalError(res, ROUTE, listed.error, { publicMessage: "Could not load the engagement" });

  if (req.method === "GET") {
    const handling = await loadHandling(supabaseAdmin, engagement.id);
    if (!handling.ok) return respondInternalError(res, ROUTE, handling.error, { publicMessage: "Could not load the engagement" });
    const h = handling.data;
    const editors = detailsEditors(h);
    return res.status(200).json({
      secrets: listed.data,
      canAdd: !ended && hosts.length > 0,
      hosts,
      evidence: { days: h.evidence_retention_days, deleteOn: evidenceDeleteDate(engagement, h.evidence_retention_days, now), deletedAt: h.evidence_deleted_at },
      approval: h.approved_at ? { at: h.approved_at, secondPerson: Boolean(h.approved_by && editors.length > 0 && !editors.includes(h.approved_by)) } : null,
    });
  }

  const body = parseBody(bodySchema, req.body, res);
  if (!body) return;
  if (!access.isOwner) return res.status(403).json({ error: "Only the customer can use this." });
  const event = (action: string, metadata: Record<string, unknown>): AuditEvent => ({ actorId: callerId, ownerId: engagement.owner, action, resourceType: "engagement", resourceId: engagement.id, metadata });
  const audit = (action: string, metadata: Record<string, unknown>) => logAuditEvent(supabaseAdmin, event(action, metadata));

  if (body.action === "erase") {
    const erased = await eraseSecrets(supabaseAdmin, engagement.id, body.secretId);
    if (!erased.ok) return respondInternalError(res, ROUTE, erased.error, { publicMessage: "Could not erase it" });
    if (erased.data === 0) return res.status(409).json({ error: "That one has already been erased." });
    await audit("engagement_secret.erased", { secret_id: body.secretId });
    return res.status(200).json({ ok: true });
  }

  if (ended) return res.status(409).json({ error: "This engagement has ended, so its passwords and keys have been erased." });

  if (body.action === "open") {
    const opened = await openSecret(supabaseAdmin, engagement.id, body.secretId, ["found"], () => recordAuditEvent(supabaseAdmin, event("engagement_secret.opened", { secret_id: body.secretId })));
    if (!opened.ok) return respondInternalError(res, ROUTE, opened.error, { publicMessage: "notRecorded" in opened ? OPENING_NOT_RECORDED : "Could not open it" });
    if (!opened.data) return res.status(404).json({ error: "There's nothing to show for that one." });
    return res.status(200).json(opened.data);
  }

  if (!isCredentialEncryptionConfigured()) return res.status(503).json({ error: ENCRYPTION_NOT_CONFIGURED_MESSAGE });
  const host = body.host.toLowerCase();
  if (!hosts.includes(host)) return res.status(400).json({ error: "Choose a system that is in scope." });
  // The label is stored readable and shown in lists.
  if (holdsSecret(body.label)) return res.status(400).json({ error: "Keep the password out of the description: that part isn't sealed." });
  if (listed.data.filter((s) => !s.erased_at).length >= MAX_SECRETS) return res.status(409).json({ error: `An engagement can hold ${MAX_SECRETS} at a time. Erase one first.` });
  const saved = await addSecret(supabaseAdmin, { engagementId: engagement.id, owner: engagement.owner, callerId, kind: "for_testing", host, label: body.label, username: body.username, secret: body.secret });
  if (!saved.ok) return respondInternalError(res, ROUTE, saved.error, { publicMessage: "Could not save it" });
  await audit("engagement_secret.added", { secret_id: saved.data, kind: "for_testing" });
  return res.status(201).json({ id: saved.data });
}

