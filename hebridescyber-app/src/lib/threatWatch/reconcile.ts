// From an assessment to a database write (docs/THREAT-WATCH.md §4.3, §10.2).
// Pure: planExposure() compares the stored row with the engine's new
// assessment and says what changes and which events to log. Nothing changes,
// and no event is written, unless the verdict, the status or the evidence
// hash actually moved, so re-running the job is a no-op (only
// last_checked_at is stamped).
//
// A failed check (verdict "error") never closes or downgrades anything
// (rule 7): an Exposed or Possibly exposed record keeps its verdict and
// evidence and gains check_error; only a Not seen record, which claimed a
// working look, becomes Couldn't check.
import { asFailedCheck, type Assessment, type Evidence } from "./engine";
import type { Confidence, Reason, Verdict } from "./reasons";
import { SETTLED_STATUSES, transitionExposure, type ExposureStatus } from "./transitions";

export type CheckError = { reason: Reason; note: string | null; at: string };

/** The columns of threat_exposures the engine reads and writes. */
export type ExposureRow = {
  id: string;
  threat_id: string;
  asset_id: string;
  verdict: Verdict;
  confidence: Confidence;
  reason: Reason;
  evidence: Evidence | Record<string, unknown>;
  evidence_hash: string;
  catalogue_version: number;
  status: ExposureStatus | null;
  check_error: CheckError | null;
  first_seen_at: string;
  last_checked_at: string;
  last_changed_at: string;
  verified_at: string | null;
  // The fix tracker's columns (trackerFields.ts).
  patched_at?: string | null;
  due_at?: string | null;
  sla_breached_at?: string | null;
  accepted_until?: string | null;
  // An approved "not affected" statement (phase 7b).
  vex_justification?: string | null;
  vex_detail?: string | null;
};

export type ExposurePatch = Partial<Omit<ExposureRow, "id" | "threat_id" | "asset_id">>;

export type EventDraft = { kind: string; from_value: string | null; to_value: string | null; detail: Record<string, unknown> };

export type ExposurePlan =
  /** A new row. */
  | { action: "insert"; row: Omit<ExposureRow, "id" | "threat_id" | "asset_id">; events: EventDraft[] }
  /** A material change to an existing row. */
  | { action: "update"; patch: ExposurePatch; events: EventDraft[] }
  /** Nothing moved: only last_checked_at is stamped. */
  | { action: "touch" };

const noteOf = (a: Assessment): string | null => (typeof a.evidence.observed.note === "string" ? a.evidence.observed.note : null);

/**
 * An error page, or a host that showed no open port at all, can't show that
 * something is gone. It can't close an open exposure: it counts as a failed
 * check of it.
 */
function withheld(existing: ExposureRow | null, a: Assessment): Assessment {
  const open = existing?.status && !SETTLED_STATUSES.has(existing.status);
  return open ? asFailedCheck(a) : a;
}

/** Evidence collected after the row last changed (so after "I've patched it") still shows it Exposed. */
function patchDisproved(existing: ExposureRow, a: Assessment): boolean {
  if (a.verdict !== "exposed" || !existing.status || SETTLED_STATUSES.has(existing.status)) return false;
  if (existing.status !== "patched_unverified" && !existing.patched_at) return false;
  return a.evidence.observedAt !== null && Date.parse(a.evidence.observedAt) > Date.parse(existing.last_changed_at);
}

/** Possibly exposed, with an affected version in front of us. The other reasons mean we couldn't see the version. */
const AFFECTED_VERSION: ReadonlySet<Reason> = new Set<Reason>(["in_range_unconfirmed", "conditional_range", "condition_unknown", "condition_not_met_now", "distro_packaged"]);

export function planExposure(existing: ExposureRow | null, assessment: Assessment, now: string): ExposurePlan {
  const a = withheld(existing, assessment);
  const version = a.evidence.catalogueVersion;
  const fresh = { verdict: a.verdict, confidence: a.confidence, reason: a.reason, evidence: a.evidence, evidence_hash: a.evidenceHash, catalogue_version: version };

  if (!existing) {
    const t = transitionExposure(null, { type: "assessment", verdict: a.verdict, fixEvidence: a.fixEvidence });
    const status = t.ok ? t.status : null;
    // A first Not seen is the baseline, not news: no event for it.
    const events: EventDraft[] = a.verdict === "not_seen" ? [] : [{ kind: "first_assessed", from_value: null, to_value: a.verdict, detail: { reason: a.reason } }];
    if (t.ok && t.event) events.push({ kind: t.event.kind, from_value: t.event.from, to_value: t.event.to, detail: {} });
    return {
      action: "insert",
      row: { ...fresh, status, check_error: null, first_seen_at: now, last_checked_at: now, last_changed_at: now, verified_at: null },
      events,
    };
  }

  if (a.verdict === "error") {
    // `at` is when checks started failing, so it survives a change of reason.
    const checkError: CheckError = { reason: a.reason, note: noteOf(a), at: existing.check_error?.at ?? now };
    if (existing.verdict === "exposed" || existing.verdict === "possibly_exposed") {
      // Keep the last good verdict and evidence; record the failed check once.
      if (existing.check_error?.reason === a.reason && existing.check_error.note === checkError.note) return { action: "touch" };
      return { action: "update", patch: { check_error: checkError }, events: [{ kind: "check_failed", from_value: existing.verdict, to_value: existing.verdict, detail: { reason: a.reason, note: checkError.note } }] };
    }
    if (existing.verdict === "error" && existing.evidence_hash === a.evidenceHash) return existing.catalogue_version === version ? { action: "touch" } : { action: "update", patch: { catalogue_version: version }, events: [] };
    // Not seen (or a different failure) becomes Couldn't check; the status is untouched.
    const changed = existing.verdict !== "error";
    return {
      action: "update",
      // Still failing, for another reason: last_changed_at stays the day it started.
      patch: { ...fresh, check_error: null, ...(changed ? { last_changed_at: now } : {}) },
      events: [{ kind: changed ? "verdict_changed" : "evidence_changed", from_value: existing.verdict, to_value: "error", detail: { reason: a.reason, note: checkError.note } }],
    };
  }

  const disproved = patchDisproved(existing, a);
  // One threat can name several products: a safe version of one says nothing about the one that raised this.
  const raisedBy = (existing.evidence as Partial<Evidence>).ruleId;
  const fixEvidence = a.fixEvidence && !(raisedBy && a.unfixedRuleIds?.includes(raisedBy));
  const t = transitionExposure(existing.status, { type: "assessment", verdict: a.verdict, fixEvidence, patchDisproved: disproved, evidenceChanged: existing.evidence_hash !== a.evidenceHash, affectedVersion: AFFECTED_VERSION.has(a.reason) });
  const nextStatus = t.ok ? t.status : existing.status;
  const verdictChanged = existing.verdict !== a.verdict;
  const hashChanged = existing.evidence_hash !== a.evidenceHash;
  const statusChanged = nextStatus !== existing.status;
  const recovered = existing.check_error !== null;

  if (!verdictChanged && !hashChanged && !statusChanged && !recovered && !disproved) {
    return existing.catalogue_version === version ? { action: "touch" } : { action: "update", patch: { catalogue_version: version }, events: [] };
  }

  const events: EventDraft[] = [];
  if (verdictChanged) events.push({ kind: "verdict_changed", from_value: existing.verdict, to_value: a.verdict, detail: { reason: a.reason } });
  else if (hashChanged) events.push({ kind: "evidence_changed", from_value: existing.verdict, to_value: a.verdict, detail: { reason: a.reason } });
  if (t.ok && t.event) events.push({ kind: t.event.kind, from_value: t.event.from, to_value: t.event.to, detail: disproved ? { still_exposed: true } : {} });
  if (disproved && existing.patched_at) events.push({ kind: "patched_recorded", from_value: null, to_value: null, detail: { patched_at: null, still_exposed: true } });
  if (recovered && !verdictChanged && !hashChanged) events.push({ kind: "check_recovered", from_value: null, to_value: a.verdict, detail: {} });

  const patch: ExposurePatch = { check_error: null };
  if (verdictChanged || hashChanged) Object.assign(patch, fresh, { last_changed_at: now });
  else if (existing.catalogue_version !== version) patch.catalogue_version = version;
  if (statusChanged) {
    patch.status = nextStatus;
    patch.last_changed_at = now;
    if (nextStatus === "verified_fixed") patch.verified_at = now;
  }
  // The date they gave can't have been the fix.
  if (disproved && existing.patched_at) Object.assign(patch, { patched_at: null, last_changed_at: now });
  return { action: "update", patch, events };
}

// ---- Owner summaries ---------------------------------------------------------------------

export type SummaryCounts = { exposed: number; possibly: number; not_seen: number; error: number; fixed: number; check_failed: number };

export const emptyCounts = (): SummaryCounts => ({ exposed: 0, possibly: 0, not_seen: 0, error: 0, fixed: 0, check_failed: 0 });

/** The board's counts for one threat, from its current exposure rows. */
export function summarise(rows: Array<Pick<ExposureRow, "verdict" | "status" | "check_error">>): SummaryCounts {
  const c = emptyCounts();
  for (const r of rows) {
    if (r.verdict === "exposed") c.exposed++;
    else if (r.verdict === "possibly_exposed") c.possibly++;
    else if (r.verdict === "not_seen") c.not_seen++;
    else c.error++;
    if (r.status === "verified_fixed") c.fixed++;
    if (r.check_error && (r.verdict === "exposed" || r.verdict === "possibly_exposed")) c.check_failed++;
  }
  return c;
}

export const sameCounts = (a: SummaryCounts, b: SummaryCounts) =>
  a.exposed === b.exposed && a.possibly === b.possibly && a.not_seen === b.not_seen && a.error === b.error && a.fixed === b.fixed && a.check_failed === b.check_failed;
