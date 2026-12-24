// Two-person risk acceptance (docs/THREAT-WATCH.md §6.3). Someone who can act
// on the account asks, with a reason and an end date at most 90 days away. The
// account owner or a team admin, and not the person who asked, approves or
// rejects. An account with one user approves its own request after typing a
// confirmation, and the record says self-approved.
//
// An accepted risk is still an open hole. It never counts as fixed, for Cyber
// Essentials or anything else, and it reopens by itself when it expires.
//
// A "not affected" statement (phase 7b, §3.8) uses the same request and the
// same table (kind not_affected): the account owner or a team admin asks,
// with one of the five justifications and a note, and someone else who can
// approve says yes. It goes to others (the VEX export) as a fact, so the only
// self-approval is on an account where nobody else could approve: worked out
// from the team at approval time, never stored. A self-approved statement says
// so in the audit log, on the tracker and in the VEX export, and stays valid
// if the account later gains an approver. It has no end date; the engine
// reopens it when new evidence shows the asset Exposed.
//
// Every status change goes through transitionExposure(), and is written only
// if the exposure is still in the status that was read, so two people acting
// at once can't both win.
import type { SupabaseClient } from "@supabase/supabase-js";
import { z } from "zod";
import { logAuditEvent } from "../audit";
import { isMissingSchemaError } from "../dbErrors";
import { refreshPrioritiesQuietly } from "./priorityWrite";
import { MAX_ACCEPTANCE_DAYS, SELF_APPROVE_PHRASE, transitionExposure, type ApprovalKind, type ExposureStatus, type TransitionEvent } from "./transitions";
import { NOT_AFFECTED_JUSTIFICATIONS, VEX_DETAIL_MAX, VEX_DETAIL_MIN, type NotAffectedJustification } from "./vexJustifications";

export const RISK_REASON_MIN = 10;
export const RISK_REASON_MAX = 1000;
export { SELF_APPROVE_PHRASE };

const DAY_MS = 24 * 60 * 60 * 1000;
const isoTime = z.string().datetime({ offset: true });

export const riskActionSchema = z.discriminatedUnion("action", [
  z.object({ action: z.literal("request"), reason: z.string().trim().min(RISK_REASON_MIN).max(RISK_REASON_MAX), until: isoTime }).strict(),
  z.object({ action: z.literal("request_not_affected"), justification: z.enum(NOT_AFFECTED_JUSTIFICATIONS), detail: z.string().trim().min(VEX_DETAIL_MIN).max(VEX_DETAIL_MAX) }).strict(),
  z.object({ action: z.literal("approve"), confirmation: z.string().max(60).optional() }).strict(),
  z.object({ action: z.literal("reject"), note: z.string().trim().max(RISK_REASON_MAX).optional() }).strict(),
]);

export type AcceptanceRow = {
  id: string;
  exposure_id: string;
  kind: ApprovalKind;
  vex_justification: NotAffectedJustification | null;
  vex_detail: string | null;
  requester: string | null;
  reason: string;
  requested_at: string;
  requested_until: string;
  decision: "approved" | "rejected" | "superseded" | null;
  approver: string | null;
  decided_at: string | null;
  decision_note: string | null;
  self_approved: boolean;
  expires_at: string | null;
  expired_at: string | null;
};
export const ACCEPTANCE_COLUMNS = "id, exposure_id, kind, vex_justification, vex_detail, requester, reason, requested_at, requested_until, decision, approver, decided_at, decision_note, self_approved, expires_at, expired_at";

export type RiskFailure = { ok: false; status: 400 | 403 | 404 | 409 | 500 | 503; error: string; code?: string };
export type RiskResult = { ok: true; status: ExposureStatus } | RiskFailure;

const NOT_READY = "Risk acceptance isn't available on this server yet.";
const CONFLICT: RiskFailure = { ok: false, status: 409, error: "The exposure changed while you were updating it. Reload and try again.", code: "conflict" };
const dbFailure = (error: { message: string; code?: string | null }): RiskFailure =>
  isMissingSchemaError(error) ? { ok: false, status: 503, error: NOT_READY } : { ok: false, status: 500, error: error.message };

type Exposure = { id: string; owner: string; threat_id: string; status: ExposureStatus | null };

async function readExposure(supabase: SupabaseClient, ownerId: string, exposureId: string): Promise<Exposure | RiskFailure> {
  const { data, error } = await supabase.from("threat_exposures").select("id, owner, threat_id, status").eq("id", exposureId).eq("owner", ownerId).maybeSingle();
  if (error) return dbFailure(error);
  return data ? (data as Exposure) : { ok: false, status: 404, error: "Exposure not found" };
}

/** Write the new status only if the row still has the one we read. True when it did. */
async function moveStatus(supabase: SupabaseClient, exposure: Exposure, to: ExposureStatus, patch: Record<string, unknown>, now: string): Promise<boolean | RiskFailure> {
  const { data, error } = await supabase
    .from("threat_exposures")
    .update({ status: to, last_changed_at: now, ...patch })
    .eq("id", exposure.id)
    .eq("owner", exposure.owner)
    .eq("status", exposure.status as string)
    .select("id");
  if (error) return dbFailure(error);
  return ((data ?? []) as unknown[]).length > 0;
}

async function record(supabase: SupabaseClient, exposure: Exposure, event: TransitionEvent, actorId: string | null, now: string, detail: Record<string, unknown>, action: string) {
  const { error } = await supabase
    .from("threat_exposure_events")
    .insert({ exposure_id: exposure.id, owner: exposure.owner, actor: actorId, at: now, kind: event.kind, from_value: event.from, to_value: event.to, detail });
  if (error) console.error(`[threatWatch] exposure ${exposure.id} moved to ${event.to} but its history could not be written: ${error.message}`);
  await logAuditEvent(supabase, { actorId, ownerId: exposure.owner, action, resourceType: "threat_exposure", resourceId: exposure.id, metadata: { threat_id: exposure.threat_id, ...detail } });
}

export async function requestRiskAcceptance(
  supabase: SupabaseClient,
  args: { ownerId: string; actorId: string; exposureId: string; reason: string; until: string; now?: Date }
): Promise<RiskResult> {
  const now = args.now ?? new Date();
  const nowIso = now.toISOString();
  const until = Date.parse(args.until);
  if (Number.isNaN(until) || until <= now.getTime()) return { ok: false, status: 400, error: "Choose an end date in the future.", code: "acceptance_until_required" };
  if (until - now.getTime() > MAX_ACCEPTANCE_DAYS * DAY_MS) return { ok: false, status: 400, error: `A risk can be accepted for at most ${MAX_ACCEPTANCE_DAYS} days.`, code: "acceptance_too_long" };

  const exposure = await readExposure(supabase, args.ownerId, args.exposureId);
  if ("ok" in exposure) return exposure;
  const t = transitionExposure(exposure.status, { type: "request_risk", actor: args.actorId });
  if (!t.ok) return { ok: false, status: 409, error: t.message, code: t.code };

  // Prove the table is there before moving anything.
  const ready = await supabase.from("threat_risk_acceptances").select("id").eq("exposure_id", exposure.id).limit(1);
  if (ready.error) return dbFailure(ready.error);

  // The status moves first: it is what decides between two people asking at
  // once. Only the winner may clear a request left undecided when the exposure
  // last closed by itself, so nobody can clear the winner's.
  const moved = await moveStatus(supabase, exposure, "risk_requested", {}, nowIso);
  if (moved !== true) return moved === false ? CONFLICT : moved;
  const stale = await supabase.from("threat_risk_acceptances").update({ decision: "superseded", decided_at: nowIso }).eq("exposure_id", exposure.id).is("decision", null);
  const { error } = stale.error ? stale : await supabase
    .from("threat_risk_acceptances")
    .insert({ owner: exposure.owner, exposure_id: exposure.id, kind: "accept_risk", requester: args.actorId, reason: args.reason, requested_at: nowIso, requested_until: new Date(until).toISOString() });
  if (error) {
    const back = await moveStatus(supabase, { ...exposure, status: "risk_requested" }, exposure.status as ExposureStatus, {}, nowIso);
    if (back !== true) console.error(`[threatWatch] exposure ${exposure.id} is risk_requested without a request row; a reject reopens it.`);
    return dbFailure(error);
  }
  await record(supabase, exposure, t.event!, args.actorId, nowIso, { until: new Date(until).toISOString() }, "threat_risk.requested");
  return { ok: true, status: "risk_requested" };
}

/** Who may decide: the account owner or a team admin (§6.2). */
export const canApproveRisk = (role: string | null) => role === "owner" || role === "admin";

/** True when nobody on the account but the caller could approve. Read from the team as it is now. */
export const noOtherApprover = (people: ReadonlyArray<{ id: string; role: string }>, callerId: string): boolean =>
  !people.some((p) => p.id !== callerId && canApproveRisk(p.role));

/** Added to the detail the VEX export carries, since CycloneDX has no field for who approved. */
export const SELF_APPROVED_VEX_NOTE = "Self-approved: nobody else on this account could approve it.";

/**
 * Ask for an exposure to be marked not affected. The account owner or a team
 * admin asks; someone else approves (decideRiskAcceptance).
 */
export async function requestNotAffected(
  supabase: SupabaseClient,
  args: { ownerId: string; actorId: string; role: string | null; exposureId: string; justification: NotAffectedJustification; detail: string; now?: Date }
): Promise<RiskResult> {
  const nowIso = (args.now ?? new Date()).toISOString();
  if (!canApproveRisk(args.role)) return { ok: false, status: 403, error: "Only the account owner or a team admin can say an asset isn't affected." };
  const detail = args.detail.trim();
  if (!(NOT_AFFECTED_JUSTIFICATIONS as readonly string[]).includes(args.justification) || detail.length < VEX_DETAIL_MIN || detail.length > VEX_DETAIL_MAX) {
    return { ok: false, status: 400, error: `Choose a reason and explain it in ${VEX_DETAIL_MIN} to ${VEX_DETAIL_MAX} characters.` };
  }
  const exposure = await readExposure(supabase, args.ownerId, args.exposureId);
  if ("ok" in exposure) return exposure;
  const t = transitionExposure(exposure.status, { type: "request_risk", actor: args.actorId, kind: "not_affected" });
  if (!t.ok) return { ok: false, status: 409, error: t.message, code: t.code };

  const ready = await supabase.from("threat_risk_acceptances").select("id").eq("exposure_id", exposure.id).limit(1);
  if (ready.error) return dbFailure(ready.error);
  const moved = await moveStatus(supabase, exposure, "risk_requested", {}, nowIso);
  if (moved !== true) return moved === false ? CONFLICT : moved;
  const stale = await supabase.from("threat_risk_acceptances").update({ decision: "superseded", decided_at: nowIso }).eq("exposure_id", exposure.id).is("decision", null);
  // requested_until is required by the table; a statement has no end, so it is the request time.
  const { error } = stale.error
    ? stale
    : await supabase.from("threat_risk_acceptances").insert({
        owner: exposure.owner,
        exposure_id: exposure.id,
        kind: "not_affected",
        vex_justification: args.justification,
        vex_detail: detail,
        requester: args.actorId,
        reason: detail,
        requested_at: nowIso,
        requested_until: nowIso,
      });
  if (error) {
    const back = await moveStatus(supabase, { ...exposure, status: "risk_requested" }, exposure.status as ExposureStatus, {}, nowIso);
    if (back !== true) console.error(`[threatWatch] exposure ${exposure.id} is risk_requested without a request row; a reject reopens it.`);
    return dbFailure(error);
  }
  await record(supabase, exposure, t.event!, args.actorId, nowIso, { justification: args.justification }, "threat_risk.not_affected_requested");
  return { ok: true, status: "risk_requested" };
}

export async function decideRiskAcceptance(
  supabase: SupabaseClient,
  args: {
    ownerId: string;
    actorId: string;
    /** The caller's role on the account. */
    role: string | null;
    exposureId: string;
    approve: boolean;
    /** True only when we know the account has no one else on it. */
    soleUser: boolean;
    /** True only when we know nobody else on the account could approve (a "not affected" statement's test). */
    noOtherApprover?: boolean;
    confirmation?: string;
    note?: string;
    now?: Date;
  }
): Promise<RiskResult> {
  const nowIso = (args.now ?? new Date()).toISOString();
  if (!canApproveRisk(args.role)) return { ok: false, status: 403, error: "Only the account owner or a team admin can decide this." };
  const exposure = await readExposure(supabase, args.ownerId, args.exposureId);
  if ("ok" in exposure) return exposure;
  const { data, error } = await supabase.from("threat_risk_acceptances").select(ACCEPTANCE_COLUMNS).eq("exposure_id", exposure.id).is("decision", null).maybeSingle();
  if (error) return dbFailure(error);
  const request = data as AcceptanceRow | null;
  // A request whose requester has since been deleted can't be shown to be someone else's.
  if (args.approve && exposure.status === "risk_requested" && !request?.requester) {
    return { ok: false, status: 409, error: "We can't tell who asked for this. Reject it and ask again.", code: "no_request" };
  }

  const kind: ApprovalKind = request?.kind ?? "accept_risk";
  if (args.approve && kind === "accept_risk" && request && Date.parse(request.requested_until) <= Date.parse(nowIso)) {
    return { ok: false, status: 409, error: "The end date they asked for has passed. Reject it and ask again.", code: "acceptance_until_required" };
  }
  const confirmed = (args.confirmation ?? "").trim().toUpperCase() === SELF_APPROVE_PHRASE;
  const t = transitionExposure(exposure.status, {
    type: "decide_risk",
    approve: args.approve,
    actor: args.actorId,
    requester: request?.requester ?? "",
    acceptedUntil: request?.requested_until ?? null,
    now: nowIso,
    selfApproval: (request?.kind ?? "accept_risk") === "not_affected" ? { soleUser: args.noOtherApprover === true, confirmed: true } : { soleUser: args.soleUser, confirmed },
    kind,
  });
  if (!t.ok) {
    const askSelf = t.code === "same_person" && args.soleUser && kind === "accept_risk";
    const error = askSelf ? `Type ${SELF_APPROVE_PHRASE} to approve your own request.` : t.message;
    return { ok: false, status: 409, error, code: askSelf ? "confirmation_required" : t.code };
  }

  const statement = kind === "not_affected";
  const until = args.approve && !statement ? request!.requested_until : null;
  const self = args.approve && args.actorId === request!.requester;
  const patch =
    statement && args.approve
      ? { accepted_until: null, vex_justification: request!.vex_justification, vex_detail: self ? [request!.vex_detail, SELF_APPROVED_VEX_NOTE].filter(Boolean).join(" ") : request!.vex_detail }
      : { accepted_until: until };
  const moved = await moveStatus(supabase, exposure, t.status as ExposureStatus, patch, nowIso);
  if (moved !== true) return moved === false ? CONFLICT : moved;
  if (request) {
    const decided = await supabase
      .from("threat_risk_acceptances")
      .update({ decision: args.approve ? "approved" : "rejected", approver: args.actorId, decided_at: nowIso, decision_note: args.note || null, self_approved: self, expires_at: until })
      .eq("id", request.id)
      .is("decision", null)
      .select("id");
    if (decided.error || ((decided.data ?? []) as unknown[]).length === 0) {
      // No accepted risk without its record: put the request back.
      await moveStatus(supabase, { ...exposure, status: t.status }, "risk_requested", { accepted_until: null }, nowIso);
      return decided.error ? dbFailure(decided.error) : CONFLICT;
    }
  }
  await record(
    supabase,
    exposure,
    t.event!,
    args.actorId,
    nowIso,
    statement
      ? { requester: request?.requester ?? null, justification: request?.vex_justification ?? null, ...(args.approve ? { self_approved: self } : {}) }
      : args.approve
        ? { until, requester: request!.requester, self_approved: self }
        : { requester: request?.requester ?? null },
    statement ? (args.approve ? "threat_risk.not_affected_approved" : "threat_risk.not_affected_rejected") : args.approve ? "threat_risk.approved" : "threat_risk.rejected"
  );
  // An accepted risk drops to the bottom of the list until it ends; a statement for good.
  if (args.approve) await refreshPrioritiesQuietly(supabase, exposure.owner, { exposureIds: [exposure.id], now: args.now });
  return { ok: true, status: t.status as ExposureStatus };
}

/**
 * New evidence showed an asset with an approved "not affected" statement
 * Exposed, and the engine reopened it: the statement stops standing. The
 * request row keeps it as history, stamped with when it ended. Best-effort:
 * the exposure has already reopened, which is what matters.
 */
export async function withdrawStatement(supabase: SupabaseClient, ownerId: string, exposureId: string, nowIso: string): Promise<void> {
  const { error } = await supabase
    .from("threat_risk_acceptances")
    .update({ expired_at: nowIso })
    .eq("exposure_id", exposureId)
    .eq("kind", "not_affected")
    .eq("decision", "approved")
    .is("expired_at", null);
  if (error && !isMissingSchemaError(error)) console.error(`[threatWatch] exposure ${exposureId} reopened but its statement could not be marked ended: ${error.message}`);
  await logAuditEvent(supabase, { actorId: null, ownerId, action: "threat_risk.not_affected_reopened", resourceType: "threat_exposure", resourceId: exposureId, metadata: { source: "threat-watch" } });
}

/** Reopen every acceptance that has run out (§4.3). Run by run-threat-watch.ts. */
export async function expireAcceptances(supabase: SupabaseClient, now: Date): Promise<{ expired: number; errors: string[] }> {
  const nowIso = now.toISOString();
  const out = { expired: 0, errors: [] as string[] };
  const { data, error } = await supabase.from("threat_exposures").select("id, owner, threat_id, status, accepted_until").eq("status", "risk_accepted").lte("accepted_until", nowIso).limit(1000);
  if (error) return isMissingSchemaError(error) ? out : { ...out, errors: [`Could not read accepted risks: ${error.message}`] };
  const reopened = new Map<string, string[]>();
  for (const row of (data ?? []) as Array<Exposure & { accepted_until: string | null }>) {
    const t = transitionExposure(row.status, { type: "expire_acceptance", acceptedUntil: row.accepted_until, now: nowIso });
    if (!t.ok || !t.event) continue;
    const moved = await moveStatus(supabase, row, t.status as ExposureStatus, { accepted_until: null }, nowIso);
    if (moved === false) continue;
    if (moved !== true) {
      out.errors.push(`Could not reopen exposure ${row.id}: ${moved.error}`);
      continue;
    }
    const closed = await supabase.from("threat_risk_acceptances").update({ expired_at: nowIso }).eq("exposure_id", row.id).eq("kind", "accept_risk").eq("decision", "approved").is("expired_at", null);
    if (closed.error && !isMissingSchemaError(closed.error)) out.errors.push(`Could not stamp an expired acceptance: ${closed.error.message}`);
    await record(supabase, row, t.event, null, nowIso, { accepted_until: row.accepted_until, source: "threat-watch" }, "threat_risk.expired");
    out.expired++;
    reopened.set(row.owner, [...(reopened.get(row.owner) ?? []), row.id]);
  }
  for (const [owner, exposureIds] of reopened) await refreshPrioritiesQuietly(supabase, owner, { exposureIds, now });
  return out;
}
