// /api/admin/engagement-handling — our side of an engagement's secrets, evidence
// date and approval (migration 113).
//   GET  ?engagementId=<id> → { secrets, evidence, approval, hosts }: no values
//   POST { engagementId, action, ... }:
//     add        { host, label, username?, secret } a secret found in the test
//     open       { secretId } shows one, of either kind
//     erase      { secretId }
//     retention  { days } how long evidence is kept after the engagement ends
// Admins, and testers assigned to the engagement: they add one they found, and open
// one only if an admin allowed them to and while testing is open.
// Every opening is audited with who and which, never the value, before the value is
// opened: if that can't be recorded, it stays shut.
import type { NextApiRequest, NextApiResponse } from "next";
import { z } from "zod";
import { supabaseAdmin } from "@/lib/adminAuth";
import { logAuditEvent, recordAuditEvent, type AuditEvent } from "@/lib/audit";
import { ENCRYPTION_NOT_CONFIGURED_MESSAGE, isCredentialEncryptionConfigured } from "@/lib/credentialEncryption";
import { EVIDENCE_DAYS, MAX_SECRETS, OPENING_NOT_RECORDED, addSecret, detailsEditors, endedAt, eraseSecrets, evidenceDeleteDate, listSecrets, loadHandling, openSecret, secondApproverRequired } from "@/lib/engagementHandling";
import { failFor, requireEngagementStaff, testingOpen } from "@/lib/engagementStaff";
import { wasInScope } from "@/lib/engagementProgress";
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
  const staff = await requireEngagementStaff(req, "engagement-handling");
  if (!staff) return res.status(403).json({ error: "You can't do that on this engagement." });
  const { id: staffId, tester } = staff;
  const fail = failFor(res, "admin/engagement-handling", tester);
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
  if (loaded.status !== "ok") return fail(loaded.status === "error" ? loaded.error : null, loaded.status === "error" ? "Could not load the engagement" : "Engagements aren't available yet.");
  const engagement = loaded.data;
  const now = new Date();
  const event = (action: string, metadata: Record<string, unknown>): AuditEvent => ({ actorId: staffId, ownerId: engagement.owner, action, resourceType: "engagement", resourceId: id, metadata });
  const audit = (action: string, metadata: Record<string, unknown>) => logAuditEvent(supabaseAdmin, event(action, metadata));
  res.setHeader("Cache-Control", "private, no-store");

  const mayOpen = !tester || (tester.may_open_secrets && (await testingOpen(supabaseAdmin, engagement, now)));

  if (!body && tester) {
    const secrets = await listSecrets(supabaseAdmin, id);
    if (!secrets.ok) return fail(secrets.error);
    return res.status(200).json({ secrets: secrets.data, ended: false, mayOpen });
  }
  if (!body) {
    const [secrets, handling] = await Promise.all([listSecrets(supabaseAdmin, id), loadHandling(supabaseAdmin, id)]);
    if (!secrets.ok) return fail(secrets.error);
    if (!handling.ok) return fail(handling.error);
    const h = handling.data;
    const editors = detailsEditors(h);
    const names = await people([...editors, h.approved_by]);
    return res.status(200).json({
      secrets: secrets.data,
      ended: endedAt(engagement, now) !== null,
      evidence: { days: h.evidence_retention_days, deleteOn: evidenceDeleteDate(engagement, h.evidence_retention_days, now), deletedAt: h.evidence_deleted_at },
      approval: { required: secondApproverRequired(), createdBy: h.created_by ? (names.get(h.created_by) ?? null) : null, changedBy: editors.filter((e) => e !== h.created_by).map((e) => names.get(e) ?? "an unknown account"), approvedBy: h.approved_by ? (names.get(h.approved_by) ?? null) : null, approvedAt: h.approved_at, yours: editors.includes(staffId) },
    });
  }

  if (body.action === "retention") {
    const { error } = await supabaseAdmin.from("engagements").update({ evidence_retention_days: body.days }).eq("id", id);
    if (error) return fail(error);
    await audit("engagement_evidence.retention_set", { days: body.days });
    return res.status(200).json({ ok: true });
  }
  if (body.action === "erase") {
    const erased = await eraseSecrets(supabaseAdmin, id, body.secretId);
    if (!erased.ok) return fail(erased.error);
    if (erased.data === 0) return res.status(409).json({ error: "That one has already been erased." });
    await audit("engagement_secret.erased", { secret_id: body.secretId });
    return res.status(200).json({ ok: true });
  }

  if (endedAt(engagement, now)) return res.status(409).json({ error: "This engagement has ended, so its passwords and keys have been erased." });
  if (body.action === "open") {
    if (!mayOpen) return res.status(403).json({ error: "You can open passwords only when an admin has allowed it, and while testing is open." });
    const opened = await openSecret(supabaseAdmin, id, body.secretId, ["for_testing", "found"], () => recordAuditEvent(supabaseAdmin, event("engagement_secret.opened", { secret_id: body.secretId })));
    if (!opened.ok) return "notRecorded" in opened ? res.status(500).json({ error: OPENING_NOT_RECORDED }) : fail(opened.error);
    if (!opened.data) return res.status(404).json({ error: "That one has been erased." });
    return res.status(200).json(opened.data);
  }

  if (!isCredentialEncryptionConfigured()) return res.status(503).json({ error: ENCRYPTION_NOT_CONFIGURED_MESSAGE });
  const host = body.host.toLowerCase();
  const inScope = await wasInScope(supabaseAdmin, id, host);
  if (!inScope.ok) return fail(inScope.error);
  if (!inScope.data) return res.status(400).json({ error: "That system isn't in the engagement's scope." });
  if (holdsSecret(body.label)) return res.status(400).json({ error: "Keep the value out of the description: that part isn't sealed." });
  const listed = await listSecrets(supabaseAdmin, id);
  if (!listed.ok) return fail(listed.error);
  if (listed.data.filter((s) => !s.erased_at).length >= MAX_SECRETS) return res.status(409).json({ error: `An engagement can hold ${MAX_SECRETS} at a time. Erase one first.` });
  const saved = await addSecret(supabaseAdmin, { engagementId: id, owner: engagement.owner, callerId: staffId, kind: "found", host, label: body.label, username: body.username, secret: body.secret });
  if (!saved.ok) return fail(saved.error);
  await audit("engagement_secret.added", { secret_id: saved.data, kind: "found" });
  return res.status(201).json({ id: saved.data });
}
