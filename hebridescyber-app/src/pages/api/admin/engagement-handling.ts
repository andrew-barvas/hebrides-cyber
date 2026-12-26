// /api/admin/engagement-handling — our side of an engagement's secrets, evidence
// date and approval (migration 113).
//   GET  ?engagementId=<id> → { secrets, evidence, approval, hosts }: no values
//   POST { engagementId, action, ... }:
//     add        { host, label, username?, secret } a secret found in the test
//     open       { secretId } shows one, of either kind
//     erase      { secretId }
//     retention  { days } how long evidence is kept after the engagement ends
// Admins only. Every opening is audited with who and which, never the value.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { requireAdmin, supabaseAdmin } from "@/lib/adminAuth";
import { logAuditEvent } from "@/lib/audit";
import { ENCRYPTION_NOT_CONFIGURED_MESSAGE, isCredentialEncryptionConfigured } from "@/lib/credentialEncryption";
import { EVIDENCE_DAYS, MAX_SECRETS, addSecret, endedAt, eraseSecrets, evidenceDeleteDate, lastSetBy, listSecrets, loadHandling, openSecret, secondApproverRequired } from "@/lib/engagementHandling";
import { isIncludedHost } from "@/lib/engagementProgress";
import { loadEngagement } from "@/lib/engagements";
import { isUuid } from "@/lib/exploitabilityApi";
import { holdsSecret } from "@/lib/secretText";
import { parseBody } from "@/lib/validate";

const engagementId = z.string().uuid();
const secretId = z.string().uuid();
const bodySchema = z.discriminatedUnion("action", [
  z.object({ engagementId, action: z.literal("add"), host: z.string().trim().min(1).max(253), label: z.string().trim().min(1).max(200), username: z.string().trim().max(300).default(""), secret: z.string().min(1).max(5000) }),
  z.object({ engagementId, action: z.literal("open"), secretId }),
  z.object({ engagementId, action: z.literal("erase"), secretId }),
  z.object({ engagementId, action: z.literal("retention"), days: z.number().int().min(EVIDENCE_DAYS.min).max(EVIDENCE_DAYS.max) }),
]);

async function people(ids: Array<string | null>): Promise<Map<string, string>> {
  const wanted = [...new Set(ids.filter((i): i is string => i !== null))];
  if (wanted.length === 0) return new Map();
  const { data } = await supabaseAdmin.from("users").select("id, email").in("id", wanted);
  return new Map(((data ?? []) as Array<{ id: string; email: string | null }>).map((u) => [u.id, u.email ?? u.id]));
}

export default async function handler(req: NextApiRequest, res: NextApiResponse) {
  const adminId = await requireAdmin(req);
  if (!adminId) return res.status(403).json({ error: "Admin access required" });
  if (req.method !== "GET" && req.method !== "POST") {
    res.setHeader("Allow", "GET, POST");
    return res.status(405).json({ error: "Method not allowed" });
  }
  const body = req.method === "POST" ? parseBody(bodySchema, req.body, res) : null;
  if (req.method === "POST" && !body) return;
  const id = body ? body.engagementId : req.query.engagementId;
  if (!isUuid(id)) return res.status(400).json({ error: "engagementId is required" });
  const loaded = await loadEngagement(supabaseAdmin, id);
  if (loaded.status === "not_found") return res.status(404).json({ error: "Engagement not found" });
  if (loaded.status !== "ok") return res.status(500).json({ error: loaded.status === "error" ? (loaded.error.message ?? "Could not load the engagement") : "Engagements aren't available yet." });
  const engagement = loaded.data;
  const now = new Date();
  const audit = (action: string, metadata: Record<string, unknown>) => logAuditEvent(supabaseAdmin, { actorId: adminId, ownerId: engagement.owner, action, resourceType: "engagement", resourceId: id, metadata });
  res.setHeader("Cache-Control", "private, no-store");

  if (!body) {
    const [secrets, handling] = await Promise.all([listSecrets(supabaseAdmin, id), loadHandling(supabaseAdmin, id)]);
    if (!secrets.ok) return res.status(500).json({ error: secrets.error.message });
    if (!handling.ok) return res.status(500).json({ error: handling.error.message });
    const h = handling.data;
    const names = await people([h.created_by, h.details_changed_by, h.approved_by]);
    return res.status(200).json({
      secrets: secrets.data,
      ended: endedAt(engagement, now) !== null,
      evidence: { days: h.evidence_retention_days, deleteOn: evidenceDeleteDate(engagement, h.evidence_retention_days, now), deletedAt: h.evidence_deleted_at },
      approval: { required: secondApproverRequired(), createdBy: h.created_by ? (names.get(h.created_by) ?? null) : null, changedBy: h.details_changed_by ? (names.get(h.details_changed_by) ?? null) : null, approvedBy: h.approved_by ? (names.get(h.approved_by) ?? null) : null, approvedAt: h.approved_at, yours: lastSetBy(h) === adminId },
    });
  }

  if (body.action === "retention") {
    const { error } = await supabaseAdmin.from("engagements").update({ evidence_retention_days: body.days }).eq("id", id);
    if (error) return res.status(500).json({ error: error.message });
    await audit("engagement_evidence.retention_set", { days: body.days });
    return res.status(200).json({ ok: true });
  }
  if (body.action === "erase") {
    const erased = await eraseSecrets(supabaseAdmin, id, body.secretId);
    if (!erased.ok) return res.status(500).json({ error: erased.error.message });
    if (erased.data === 0) return res.status(409).json({ error: "That one has already been erased." });
    await audit("engagement_secret.erased", { secret_id: body.secretId });
    return res.status(200).json({ ok: true });
  }

  if (endedAt(engagement, now)) return res.status(409).json({ error: "This engagement has ended, so its passwords and keys have been erased." });
  if (body.action === "open") {
    const opened = await openSecret(supabaseAdmin, id, body.secretId, ["for_testing", "found"]);
    if (!opened.ok) return res.status(500).json({ error: opened.error.message });
    if (!opened.data) return res.status(404).json({ error: "That one has been erased." });
    await audit("engagement_secret.opened", { secret_id: body.secretId });
    return res.status(200).json(opened.data);
  }

  if (!isCredentialEncryptionConfigured()) return res.status(503).json({ error: ENCRYPTION_NOT_CONFIGURED_MESSAGE });
  const host = body.host.toLowerCase();
  const inScope = await isIncludedHost(supabaseAdmin, id, host);
  if (!inScope.ok) return res.status(500).json({ error: inScope.error.message });
  if (!inScope.data) return res.status(400).json({ error: "That system isn't in the engagement's scope." });
  if (holdsSecret(body.label)) return res.status(400).json({ error: "Keep the value out of the description: that part isn't sealed." });
  const listed = await listSecrets(supabaseAdmin, id);
  if (!listed.ok) return res.status(500).json({ error: listed.error.message });
  if (listed.data.filter((s) => !s.erased_at).length >= MAX_SECRETS) return res.status(409).json({ error: `An engagement can hold ${MAX_SECRETS} at a time. Erase one first.` });
  const saved = await addSecret(supabaseAdmin, { engagementId: id, owner: engagement.owner, callerId: adminId, kind: "found", host, label: body.label, username: body.username, secret: body.secret });
  if (!saved.ok) return res.status(500).json({ error: saved.error.message });
  await audit("engagement_secret.added", { secret_id: saved.data, kind: "found" });
  return res.status(201).json({ id: saved.data });
}
