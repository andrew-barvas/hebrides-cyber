// People's changes to an exposure (docs/THREAT-WATCH.md §4.3, §7.2): status,
// assignee and patched date. Used by PATCH /api/v1/threats/{slug}/exposures/{id};
// the dashboard's fix tracker (PATCH /api/threats/exposures/{id}) uses the same. Status changes go
// through transitionExposure(), so the API can never make a move the state
// machine refuses (409). Risk acceptance is not here: it needs a person in a
// session (§7.2).
//
// Every change writes a threat_exposure_events row (the customer-visible
// history, which the alert job turns into a threat.exposure.changed event)
// and an audit event (§9).
import type { SupabaseClient } from "@supabase/supabase-js";
import { z } from "zod";
import { logAuditEvent } from "../audit";
import { transitionExposure, type ExposureStatus } from "./transitions";

export const exposureUpdateSchema = z
  .object({
    status: z.enum(["open", "in_progress", "patched_unverified"]).optional(),
    assignee: z.string().uuid().nullable().optional(),
    patched_at: z.string().datetime({ offset: true }).nullable().optional(),
  })
  .strict()
  .refine((v) => v.status !== undefined || v.assignee !== undefined || v.patched_at !== undefined, { message: "Send at least one of status, assignee or patched_at." });
export type ExposureUpdate = z.infer<typeof exposureUpdateSchema>;

export type UpdateResult =
  | { ok: true; exposure: { id: string; status: ExposureStatus | null; assignee: string | null; patched_at: string | null; last_changed_at: string }; /** Who it was given to, when that changed: the caller tells them (assignedNotice.ts). */ assignedTo?: string }
  | { ok: false; status: 400 | 404 | 409 | 500; error: string; code?: string };

type Row = { id: string; owner: string; threat_id: string; status: ExposureStatus | null; assignee: string | null; patched_at: string | null; last_changed_at: string };

/** May `userId` be assigned work on `ownerId`'s account? The owner, or anyone on its team. */
async function canBeAssigned(supabase: SupabaseClient, ownerId: string, userId: string): Promise<boolean | null> {
  if (userId === ownerId) return true;
  const { data: team, error } = await supabase.from("teams").select("id").eq("owner_id", ownerId).maybeSingle();
  if (error) return null;
  if (!team) return false;
  const { data: member, error: memberError } = await supabase.from("team_members").select("user_id").eq("team_id", (team as { id: string }).id).eq("user_id", userId).maybeSingle();
  if (memberError) return null;
  return Boolean(member);
}

export async function updateExposure(
  supabase: SupabaseClient,
  args: { ownerId: string; actorId: string; threatId: string; exposureId: string; update: ExposureUpdate; now?: Date; source?: string }
): Promise<UpdateResult> {
  const now = (args.now ?? new Date()).toISOString();
  const { data, error } = await supabase
    .from("threat_exposures")
    .select("id, owner, threat_id, status, assignee, patched_at, last_changed_at")
    .eq("id", args.exposureId)
    .eq("owner", args.ownerId)
    .eq("threat_id", args.threatId)
    .maybeSingle();
  if (error) return { ok: false, status: 500, error: error.message };
  // Another account's exposure, or another threat's, is simply not found (§7.2: never 403).
  if (!data) return { ok: false, status: 404, error: "Exposure not found" };
  const row = data as Row;
  // "Patched" without a date means today, so the 14-day record has one.
  const u: ExposureUpdate = { ...args.update };
  if (u.status === "patched_unverified" && row.status !== "patched_unverified" && u.patched_at === undefined && row.patched_at === null) u.patched_at = now;
  // Back to work means it wasn't patched after all: the old date goes, so a
  // later confirmed fix can't be dated by it.
  if (row.status === "patched_unverified" && u.status === "in_progress" && u.patched_at === undefined && row.patched_at !== null) u.patched_at = null;

  const patch: Record<string, unknown> = {};
  const events: Array<{ kind: string; from_value: string | null; to_value: string | null; detail: Record<string, unknown> }> = [];
  const audits: Array<{ action: string; metadata: Record<string, unknown> }> = [];

  if (u.status !== undefined && u.status !== row.status) {
    const t = transitionExposure(row.status, { type: "set_status", to: u.status, actor: args.actorId });
    if (!t.ok) return { ok: false, status: 409, error: t.message, code: t.code };
    patch.status = t.status;
    if (t.event) events.push({ kind: t.event.kind, from_value: t.event.from, to_value: t.event.to, detail: {} });
    audits.push({ action: "threat_exposure.status_changed", metadata: { from: row.status, to: t.status } });
  }

  if (u.assignee !== undefined && u.assignee !== row.assignee) {
    if (u.assignee !== null) {
      const allowed = await canBeAssigned(supabase, args.ownerId, u.assignee);
      if (allowed === null) return { ok: false, status: 500, error: "could not read the team" };
      if (!allowed) return { ok: false, status: 400, error: "The assignee must be the account owner or a member of its team.", code: "invalid_assignee" };
    }
    patch.assignee = u.assignee;
    events.push({ kind: "assigned", from_value: row.assignee, to_value: u.assignee, detail: {} });
    audits.push({ action: "threat_exposure.assigned", metadata: { from: row.assignee, to: u.assignee } });
  }

  if (u.patched_at !== undefined && u.patched_at !== row.patched_at) {
    if (u.patched_at !== null && Date.parse(u.patched_at) > Date.parse(now) + 5 * 60_000) {
      return { ok: false, status: 400, error: "patched_at can't be in the future.", code: "invalid_patched_at" };
    }
    patch.patched_at = u.patched_at === null ? null : new Date(u.patched_at).toISOString();
    events.push({ kind: "patched_recorded", from_value: null, to_value: null, detail: { patched_at: patch.patched_at } });
    audits.push({ action: "threat_exposure.status_changed", metadata: { patched_at: patch.patched_at } });
  }

  if (Object.keys(patch).length === 0) {
    return { ok: true, exposure: { id: row.id, status: row.status, assignee: row.assignee, patched_at: row.patched_at, last_changed_at: row.last_changed_at } };
  }
  patch.last_changed_at = now;

  // Only update the row we read, in the state we read it: a concurrent change answers 409 rather than being overwritten.
  let q = supabase.from("threat_exposures").update(patch).eq("id", row.id).eq("owner", args.ownerId);
  q = row.status === null ? q.is("status", null) : q.eq("status", row.status);
  const { data: updated, error: updateError } = await q.select("id, status, assignee, patched_at, last_changed_at").maybeSingle();
  if (updateError) return { ok: false, status: 500, error: updateError.message };
  if (!updated) return { ok: false, status: 409, error: "The exposure changed while you were updating it. Read it again and retry.", code: "conflict" };

  const { error: eventError } = await supabase
    .from("threat_exposure_events")
    .insert(events.map((e) => ({ exposure_id: row.id, owner: args.ownerId, actor: args.actorId, at: now, ...e })));
  if (eventError) console.error(`[threatWatch] exposure ${row.id} updated but its history could not be written: ${eventError.message}`);

  for (const a of audits) {
    await logAuditEvent(supabase, {
      actorId: args.actorId,
      ownerId: args.ownerId,
      action: a.action,
      resourceType: "threat_exposure",
      resourceId: row.id,
      metadata: { ...a.metadata, threat_id: row.threat_id, source: args.source ?? "api" },
    });
  }
  return { ok: true, exposure: updated as { id: string; status: ExposureStatus | null; assignee: string | null; patched_at: string | null; last_changed_at: string }, ...(typeof patch.assignee === "string" ? { assignedTo: patch.assignee } : {}) };
}
