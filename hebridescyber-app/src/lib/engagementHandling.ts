// How an engagement's sensitive parts are handled (migration 113): sign-in
// details and found secrets, evidence that is deleted on its date, a second
// person's approval, and a record of every time our side opens a customer's
// evidence.
//
// Secrets are sealed before they are stored (credentialEncryption.ts), shown one
// at a time and only on request, and erased when the engagement ends. Nothing
// here uses a secret or sends one anywhere.
import type { SupabaseClient } from "@supabase/supabase-js";
import { logAuditEvent } from "./audit";
import { decryptSecret, encryptSecret } from "./credentialEncryption";
import { isMissingSchemaError } from "./dbErrors";
import type { Loaded } from "./engagementProgress";
import { deleteScreenshots } from "./engagementScreenshots";
import type { EngagementRow } from "./engagements";

const DAY_MS = 86_400_000;
export const MAX_SECRETS = 50;
export const EVIDENCE_DAYS = { min: 30, max: 730 } as const;

export type SecretKind = "for_testing" | "found";
/** What a list shows: never the username or the secret. */
export type SecretEntry = { id: string; kind: SecretKind; host: string; label: string; created_at: string; erased_at: string | null };
type Ending = Pick<EngagementRow, "state" | "closed_at" | "aborted_at" | "expires_at">;

/**
 * When the engagement ended: closed, stopped, or past its expiry, whichever came
 * first, so closing one that had already expired doesn't put its evidence date
 * back. Null while it hasn't ended.
 */
export function endedAt(e: Ending, now: Date): string | null {
  const passed = [e.closed_at, e.aborted_at, e.expires_at].filter((d): d is string => d !== null && Date.parse(d) <= now.getTime());
  if (passed.length > 0) return passed.reduce((first, d) => (Date.parse(d) < Date.parse(first) ? d : first));
  return e.state === "closed" || e.state === "aborted" ? now.toISOString() : null;
}

/** True with EXPLOIT_SECOND_APPROVER=true. Off by default: a business with one admin couldn't authorise anything. */
export const secondApproverRequired = (env: Record<string, string | undefined> = process.env): boolean => env.EXPLOIT_SECOND_APPROVER === "true";

const LIST_COLUMNS = "id, kind, host, label, created_at, erased_at";

export async function listSecrets(admin: SupabaseClient, engagementId: string): Promise<Loaded<SecretEntry[]>> {
  const { data, error } = await admin.from("engagement_secrets").select(LIST_COLUMNS).eq("engagement_id", engagementId).order("created_at", { ascending: true });
  return error ? { ok: false, error } : { ok: true, data: (data ?? []) as SecretEntry[] };
}

export async function addSecret(admin: SupabaseClient, s: { engagementId: string; owner: string; callerId: string; kind: SecretKind; host: string; label: string; username: string; secret: string }): Promise<Loaded<string>> {
  const { data, error } = await admin
    .from("engagement_secrets")
    .insert({ engagement_id: s.engagementId, owner: s.owner, created_by: s.callerId, kind: s.kind, host: s.host, label: s.label, username_sealed: s.username ? encryptSecret(s.username) : null, secret_sealed: encryptSecret(s.secret), erased_at: null })
    .select("id")
    .single();
  return error ? { ok: false, error } : { ok: true, data: (data as { id: string }).id };
}

export const OPENING_NOT_RECORDED = "The opening couldn't be recorded, so it wasn't opened. Try again.";

/**
 * One secret, opened. Null when there is no such live secret of these kinds.
 * `record` puts the opening in the log and says whether it was stored: it runs
 * before the value is unsealed, and nothing is opened unless it succeeds.
 */
export async function openSecret(admin: SupabaseClient, engagementId: string, id: string, kinds: readonly SecretKind[], record: () => Promise<boolean>): Promise<Loaded<{ username: string; secret: string } | null> | { ok: false; error: { message: string }; notRecorded: true }> {
  const { data, error } = await admin.from("engagement_secrets").select("username_sealed, secret_sealed").eq("id", id).eq("engagement_id", engagementId).in("kind", [...kinds]).is("erased_at", null).maybeSingle();
  if (error) return { ok: false, error };
  const row = data as { username_sealed: string | null; secret_sealed: string } | null;
  if (!row) return { ok: true, data: null };
  if (!(await record())) return { ok: false, error: { message: "the opening of a stored secret could not be recorded" }, notRecorded: true };
  try {
    return { ok: true, data: { username: row.username_sealed ? decryptSecret(row.username_sealed) : "", secret: decryptSecret(row.secret_sealed) } };
  } catch {
    // The reason could describe the stored value, so it isn't passed on.
    return { ok: false, error: { message: "a stored secret could not be opened (is CREDENTIALS_ENC_KEY the key it was sealed with?)" } };
  }
}

/** Erases one live secret, or every one of the engagement's. The number erased. */
export async function eraseSecrets(admin: SupabaseClient, engagementId: string, id?: string): Promise<Loaded<number>> {
  let q = admin.from("engagement_secrets").update({ secret_sealed: null, username_sealed: null, erased_at: new Date().toISOString() }).eq("engagement_id", engagementId).is("erased_at", null);
  if (id) q = q.eq("id", id);
  const { data, error } = await q.select("id");
  return error ? { ok: false, error } : { ok: true, data: (data ?? []).length };
}

/**
 * Called the moment an engagement is closed or stopped. Never blocks that: if it
 * fails, the secrets can't be opened any more and the daily job tries again.
 */
export async function eraseSecretsAtEnd(admin: SupabaseClient, engagement: { id: string; owner: string }, actorId: string | null): Promise<void> {
  const erased = await eraseSecrets(admin, engagement.id).catch((e: Error) => ({ ok: false as const, error: { message: e.message } }));
  if (!erased.ok) console.error(`[engagement-handling] secrets of ${engagement.id} could not be erased yet:`, erased.error.message);
  else if (erased.data > 0) await logAuditEvent(admin, { actorId, ownerId: engagement.owner, action: "engagement_secret.erased_at_end", resourceType: "engagement", resourceId: engagement.id, metadata: { erased: erased.data } });
}

/** What a retest said is kept at least this long, so the customer can read it whenever the evidence date falls. */
export const RETEST_NOTE_DAYS = 30;

/**
 * Deletes the evidence and its screenshots, every note about it, the conversation and the content of each kept report,
 * keeping what was found, its result, what to do about it, and the fingerprints. The number of records it was deleted from.
 * Nothing goes while a retest is waiting under a live permission: it needs the
 * evidence, and that is 31 days at most.
 */
export async function deleteEvidence(admin: SupabaseClient, engagementId: string, now = new Date()): Promise<Loaded<number>> {
  const report = await admin.from("engagement_reports").select("id").eq("engagement_id", engagementId).maybeSingle();
  if (report.error) return { ok: false, error: report.error };
  const retests = await admin.from("engagement_retests").select("id, status, authorised_until, answered_at").eq("engagement_id", engagementId);
  if (retests.error) return { ok: false, error: retests.error };
  const asked = (retests.data ?? []) as Array<{ id: string; status: string; authorised_until: string; answered_at: string | null }>;
  if (asked.some((r) => r.status === "requested" && Date.parse(r.authorised_until) > now.getTime())) return { ok: true, data: 0 };
  const reportId = (report.data as { id: string } | null)?.id;
  const retestIds = asked.filter((r) => !r.answered_at || Date.parse(r.answered_at) + RETEST_NOTE_DAYS * DAY_MS <= now.getTime()).map((r) => r.id);
  const steps = [
    admin.from("engagement_report_versions").update({ content: null, content_deleted_at: now.toISOString() }).eq("engagement_id", engagementId).not("content", "is", null).select("id"),
    admin.from("engagement_findings").update({ evidence: "", evidence_deleted_at: now.toISOString() }).eq("engagement_id", engagementId).neq("evidence", "").select("id"),
    admin.from("engagement_activity").update({ source_ip: null }).eq("engagement_id", engagementId).not("source_ip", "is", null).select("id"),
    admin.from("engagement_messages").delete().eq("engagement_id", engagementId).select("id"),
    admin.from("engagement_findings").update({ withdrawn_reason: null }).eq("engagement_id", engagementId).not("withdrawn_reason", "is", null).select("id"),
    admin.from("engagement_findings").update({ rule_out_note: "" }).eq("engagement_id", engagementId).neq("rule_out_note", "").select("id"),
    admin.from("engagement_activity").update({ response_note: "" }).eq("engagement_id", engagementId).neq("response_note", "").select("id"),
    ...(reportId
      ? [
          admin.from("engagement_report_items").update({ evidence: "" }).eq("report_id", reportId).neq("evidence", "").select("id"),
          admin.from("engagement_report_items").update({ analyst_note: "" }).eq("report_id", reportId).neq("analyst_note", "").select("id"),
        ]
      : []),
    ...(retestIds.length
      ? [
          admin.from("engagement_retest_items").update({ note: "" }).in("retest_id", retestIds).neq("note", "").select("item_id"),
          admin.from("engagement_retests").update({ customer_note: "" }).in("id", retestIds).neq("customer_note", "").select("id"),
          admin.from("engagement_retests").update({ answer: "" }).in("id", retestIds).neq("answer", "").select("id"),
        ]
      : []),
  ];
  let count = 0;
  const reasons = await admin.from("engagement_fix_dates").update({ note: "" }).eq("engagement_id", engagementId).neq("note", "").select("id");
  // Before migration 139 there are none, and the rest must still go.
  if (reasons.error && !isMissingSchemaError(reasons.error)) return { ok: false, error: reasons.error };
  count += (reasons.data ?? []).length;
  // Nor any before migration 168.
  const notes = await admin.from("engagement_checklist").update({ note: "" }).eq("engagement_id", engagementId).neq("note", "").select("test_id");
  if (notes.error && !isMissingSchemaError(notes.error)) return { ok: false, error: notes.error };
  count += (notes.data ?? []).length;
  // Migration 171, the same way. The decisions themselves stay.
  for (const [table, column, back] of [["engagement_risk_decisions", "reason", "id"], ["engagement_readiness", "note", "item"]] as const) {
    const cleared = await admin.from(table).update({ [column]: "" }).eq("engagement_id", engagementId).neq(column, "").select(back);
    if (cleared.error && !isMissingSchemaError(cleared.error)) return { ok: false, error: cleared.error };
    count += (cleared.data ?? []).length;
  }
  for (const step of steps) {
    const { data, error } = await step;
    if (error) return { ok: false, error };
    count += (data ?? []).length;
  }
  // Last, so a file store that is down doesn't keep the rest.
  const shots = await deleteScreenshots(admin, engagementId, { now });
  return shots.ok ? { ok: true, data: count + shots.data } : shots;
}

export type HandlingRun = { secretsErased: number; evidenceDeleted: number; errors: string[] };

/**
 * The daily job: erases secrets of every engagement that has ended (expiry has no
 * route to do it), and deletes evidence whose date has come. Both can run again
 * safely, and anything written after a deletion is caught the next day.
 */
export async function applyEngagementRetention(admin: SupabaseClient, now = new Date()): Promise<HandlingRun> {
  const run: HandlingRun = { secretsErased: 0, evidenceDeleted: 0, errors: [] };
  const { data, error } = await admin.from("engagements").select("id, owner, state, closed_at, aborted_at, expires_at, evidence_retention_days");
  if (error) return { ...run, errors: [`could not read engagements: ${error.message}`] };
  for (const e of (data ?? []) as Array<Ending & { id: string; owner: string; evidence_retention_days: number }>) {
    const ended = endedAt(e, now);
    if (!ended) continue;
    const audit = (action: string, metadata: Record<string, unknown>) => logAuditEvent(admin, { actorId: null, ownerId: e.owner, action, resourceType: "engagement", resourceId: e.id, metadata });
    const erased = await eraseSecrets(admin, e.id);
    if (!erased.ok) run.errors.push(`secrets of ${e.id}: ${erased.error.message}`);
    else if (erased.data > 0) {
      run.secretsErased += erased.data;
      await audit("engagement_secret.erased_at_end", { erased: erased.data });
    }
    if (Date.parse(ended) + e.evidence_retention_days * DAY_MS > now.getTime()) continue;
    const deleted = await deleteEvidence(admin, e.id, now);
    if (!deleted.ok) run.errors.push(`evidence of ${e.id}: ${deleted.error.message}`);
    else if (deleted.data > 0) {
      const stamped = await admin.from("engagements").update({ evidence_deleted_at: now.toISOString() }).eq("id", e.id);
      if (stamped.error) run.errors.push(`evidence date of ${e.id}: ${stamped.error.message}`);
      run.evidenceDeleted += deleted.data;
      await audit("engagement_evidence.deleted", { records: deleted.data, retention_days: e.evidence_retention_days });
    }
  }
  return run;
}

/** Our side opened a customer's engagement evidence: who, when and what, never the content. */
export function auditEvidenceRead(admin: SupabaseClient, adminId: string, engagementId: string, what: string): Promise<void> {
  return logAuditEvent(admin, { actorId: adminId, ownerId: null, action: "engagement_evidence.viewed", resourceType: "engagement", resourceId: engagementId, metadata: { what } });
}

export type Handling = { evidence_retention_days: number; evidence_deleted_at: string | null; approved_at: string | null; created_by: string | null; details_changed_by: string | null; approved_by: string | null; details_editors: string[]; details_version: number };

/** Everyone whose work an approver checks: whoever created it and every admin who changed it. */
export const detailsEditors = (h: Pick<Handling, "created_by" | "details_changed_by" | "details_editors">): string[] => [...new Set([h.created_by, ...h.details_editors, h.details_changed_by].filter((id): id is string => id !== null))];

export async function loadHandling(admin: SupabaseClient, engagementId: string): Promise<Loaded<Handling>> {
  const { data, error } = await admin.from("engagements").select("evidence_retention_days, evidence_deleted_at, approved_at, created_by, details_changed_by, approved_by, details_editors, details_version").eq("id", engagementId).maybeSingle();
  if (error || !data) return { ok: false, error: error ?? { message: "no engagement row" } };
  return { ok: true, data: data as Handling };
}

/** The date evidence will be deleted, once the engagement has ended. */
export function evidenceDeleteDate(e: Ending, days: number, now: Date): string | null {
  const ended = endedAt(e, now);
  return ended ? new Date(Date.parse(ended) + days * DAY_MS).toISOString() : null;
}
