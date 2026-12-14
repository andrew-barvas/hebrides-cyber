// Finding statuses (docs/FINDING-WORKFLOW.md): one vocabulary for where a
// finding stands, decided here so the Findings Explorer, the board, the API
// and (later) Threat Watch exposures all agree. Pure — no I/O.
//
// A finding's status comes from three places, in this order of precedence:
//
//   1. The scanner (finding_lifecycle, 043). A scan that could have seen the
//      finding and didn't resolves it: status "resolved". Nothing a person
//      sets overrides that, and nobody can set "resolved" by hand.
//   2. Triage (finding_triage, 046 + 091): accepted risk, false positive,
//      not applicable, or snoozed until a date. Each needs a reason; an
//      expired row has no effect.
//   3. Work status (finding_work_status, 091): in progress, mitigated or
//      awaiting validation — where the fix stands while the finding is open.
//
// With none of those, it is "open".
//
// The scanner never writes rows 2 or 3, and they are never deleted when a
// scan resolves the finding. So:
//   - a finding marked "awaiting validation" that the next scan no longer
//     sees is resolved, as before;
//   - one the next scan still sees keeps "awaiting validation", flagged
//     `stillDetected`, rather than silently dropping back to open;
//   - one that was resolved and later reappears (finding_lifecycle reopens
//     it) comes back with the status it had, also flagged `stillDetected`.
// A person changes the status; a scan only ever adds "resolved" on top.
import {
  TRIAGE_REASON_MAX,
  TRIAGE_REASON_MIN,
  TRIAGE_STATES,
  TRIAGE_STATE_LABELS,
  expiryProblem,
  isTriageActive,
  isTriageState,
  reasonLength,
  type TriageState,
} from "./findingTriage";

export const WORK_STATUSES = ["in_progress", "mitigated", "awaiting_validation"] as const;
export type WorkStatus = (typeof WORK_STATUSES)[number];

export type FindingStatus = "open" | WorkStatus | TriageState | "resolved";

/** Display order: the life of a finding, left to right. */
export const FINDING_STATUSES: readonly FindingStatus[] = ["open", ...WORK_STATUSES, ...TRIAGE_STATES, "resolved"];

/** What a person may set. "resolved" belongs to the scanner. */
export const SETTABLE_STATUSES: readonly FindingStatus[] = FINDING_STATUSES.filter((s) => s !== "resolved");

export const FINDING_STATUS_LABELS: Record<FindingStatus, string> = {
  open: "Open",
  in_progress: "In progress",
  mitigated: "Mitigated",
  awaiting_validation: "Awaiting validation",
  ...TRIAGE_STATE_LABELS,
  resolved: "Resolved by a scan",
};

/** One line each, shown beside the "Move to…" choice. */
export const FINDING_STATUS_HINTS: Record<FindingStatus, string> = {
  open: "Nobody has started on it yet.",
  in_progress: "Someone is working on a fix. It stays in your open findings and SLA tracking.",
  mitigated:
    "A compensating control reduces the risk, but the issue itself is still there. It stays in your open findings and SLA tracking.",
  awaiting_validation:
    "A fix is in place and waiting for a scan to confirm it. The next scan that no longer sees it resolves it.",
  accepted_risk:
    "You know about this and accept it. It leaves your open findings and SLA tracking, but still counts towards your score.",
  false_positive:
    "Not a real issue on this site. It leaves your open findings and SLA tracking, and from the next scan it no longer counts towards your score.",
  snoozed: "Hidden until the date you pick, then back in your open findings with its original SLA deadline.",
  not_applicable:
    "Real, but it doesn't apply here. It leaves your open findings and SLA tracking, but still counts towards your score.",
  resolved: "A scan that could have seen it no longer does. It reopens by itself if a later scan sees it again.",
};

export function isWorkStatus(value: unknown): value is WorkStatus {
  return typeof value === "string" && (WORK_STATUSES as readonly string[]).includes(value);
}

export function isFindingStatus(value: unknown): value is FindingStatus {
  return typeof value === "string" && (FINDING_STATUSES as readonly string[]).includes(value);
}

export type StatusKind = "open" | "work" | "triage" | "resolved";

export function statusKind(status: FindingStatus): StatusKind {
  if (status === "open" || status === "resolved") return status;
  return isWorkStatus(status) ? "work" : "triage";
}

/** Whether moving to `status` needs a reason (every triage state does). */
export function needsReason(status: FindingStatus): boolean {
  return statusKind(status) === "triage";
}

export type TransitionProblem = { code: "resolved_by_scan" | "scanner_only" | "unchanged" | "reason" | "expiry"; message: string };

/**
 * Why a person may not move a finding from `from` to `to` with this reason
 * and expiry, or null if they may. The API answers 409 for the first three
 * codes (the move itself is refused) and 400 for the last two (the input is).
 */
export function transitionProblem(
  from: FindingStatus,
  to: FindingStatus,
  change: { reason?: string | null; expiresAt?: string | null },
  now: Date
): TransitionProblem | null {
  if (from === "resolved") {
    return { code: "resolved_by_scan", message: "A scan resolved this finding. It reopens by itself if a later scan sees it again." };
  }
  if (to === "resolved") {
    return { code: "scanner_only", message: "Only a scan can resolve a finding. Set it to Awaiting validation and run a scan." };
  }
  if (from === to) return { code: "unchanged", message: `It is already ${FINDING_STATUS_LABELS[to]}.` };

  const expiresAt = change.expiresAt ?? null;
  if (isTriageState(to)) {
    const length = reasonLength((change.reason ?? "").trim());
    if (length < TRIAGE_REASON_MIN) return { code: "reason", message: `reason: must be at least ${TRIAGE_REASON_MIN} characters` };
    if (length > TRIAGE_REASON_MAX) return { code: "reason", message: `reason: must be ${TRIAGE_REASON_MAX} characters or fewer` };
    const problem = expiryProblem(to, expiresAt, now);
    return problem ? { code: "expiry", message: `expiresAt: ${problem}` } : null;
  }
  if (expiresAt !== null) return { code: "expiry", message: "expiresAt: only a triage decision can have an expiry" };
  return null;
}

/** The statuses a person may move a finding to from `from` (empty once resolved). */
export function allowedTargets(from: FindingStatus): FindingStatus[] {
  if (from === "resolved") return [];
  return SETTABLE_STATUSES.filter((s) => s !== from);
}

export type EffectiveStatus = {
  status: FindingStatus;
  /** When the status was set: the triage's last change, the work status's
   *  set_at, or the scan's resolution. Null for "open". */
  since: string | null;
  /** For "resolved": the triage or work status the finding had when the scan
   *  resolved it (kept, and restored if the finding reappears). */
  previous: Exclude<FindingStatus, "open" | "resolved"> | null;
  /** A scan that started after the status was set still saw the finding.
   *  Only meaningful for work statuses: for "awaiting validation" it means
   *  the fix didn't take; for a reappeared finding, that it came back. */
  stillDetected: boolean;
};

export type StatusInputs = {
  lifecycle: { resolved_at: string | null; last_seen_at: string | null } | null;
  triage: { state: TriageState; expires_at: string | null; updated_at: string } | null;
  work: { status: WorkStatus; set_at: string } | null;
};

function after(a: string | null, b: string): boolean {
  if (!a) return false;
  const left = Date.parse(a);
  const right = Date.parse(b);
  return !Number.isNaN(left) && !Number.isNaN(right) && left > right;
}

/** Where one finding stands at `now`, by the precedence at the top of this file. */
export function effectiveStatus(input: StatusInputs, now: Date): EffectiveStatus {
  const triage = input.triage && isTriageState(input.triage.state) && isTriageActive(input.triage, now) ? input.triage : null;
  const work = input.work && isWorkStatus(input.work.status) ? input.work : null;

  if (input.lifecycle?.resolved_at) {
    return { status: "resolved", since: input.lifecycle.resolved_at, previous: triage?.state ?? work?.status ?? null, stillDetected: false };
  }
  if (triage) return { status: triage.state, since: triage.updated_at, previous: null, stillDetected: false };
  if (work) {
    return { status: work.status, since: work.set_at, previous: null, stillDetected: after(input.lifecycle?.last_seen_at ?? null, work.set_at) };
  }
  return { status: "open", since: null, previous: null, stillDetected: false };
}

/**
 * What a status change writes. The two tables are one axis each, and a
 * finding has one status, so setting one clears the other: moving to a work
 * status removes the triage row, moving to a triage state removes the work
 * row, and "open" removes both.
 */
export type StatusWritePlan = {
  upsertTriage: { state: TriageState; reason: string; expiresAt: string | null } | null;
  upsertWork: WorkStatus | null;
  deleteTriage: boolean;
  deleteWork: boolean;
};

export function planStatusWrite(to: Exclude<FindingStatus, "resolved">, change: { reason?: string | null; expiresAt?: string | null }): StatusWritePlan {
  if (isTriageState(to)) {
    return {
      upsertTriage: { state: to, reason: (change.reason ?? "").trim(), expiresAt: change.expiresAt ?? null },
      upsertWork: null,
      deleteTriage: false,
      deleteWork: true,
    };
  }
  if (isWorkStatus(to)) return { upsertTriage: null, upsertWork: to, deleteTriage: true, deleteWork: false };
  return { upsertTriage: null, upsertWork: null, deleteTriage: true, deleteWork: true };
}

// ---------------------------------------------------------------------------
// Board columns
// ---------------------------------------------------------------------------

export type BoardColumnId = "open" | WorkStatus | "closed" | "resolved";

export type BoardColumn = { id: BoardColumnId; label: string; statuses: readonly FindingStatus[] };

/** The board's columns, left to right. The four triage states share one
 *  column: each card says which, and moving a card there asks which. */
export const BOARD_COLUMNS: readonly BoardColumn[] = [
  { id: "open", label: "Open", statuses: ["open"] },
  { id: "in_progress", label: FINDING_STATUS_LABELS.in_progress, statuses: ["in_progress"] },
  { id: "mitigated", label: FINDING_STATUS_LABELS.mitigated, statuses: ["mitigated"] },
  { id: "awaiting_validation", label: FINDING_STATUS_LABELS.awaiting_validation, statuses: ["awaiting_validation"] },
  { id: "closed", label: "Closed without a fix", statuses: TRIAGE_STATES },
  { id: "resolved", label: FINDING_STATUS_LABELS.resolved, statuses: ["resolved"] },
];

export function boardColumnOf(status: FindingStatus): BoardColumnId {
  return BOARD_COLUMNS.find((c) => c.statuses.includes(status))?.id ?? "open";
}

// ---------------------------------------------------------------------------
// Threat Watch alignment
// ---------------------------------------------------------------------------

/**
 * How Threat Watch's exposure statuses (docs/THREAT-WATCH.md §4.3) map onto
 * this vocabulary, so phase 7's filters, saved views and board can share
 * these labels and columns rather than fork them. Exposures have no
 * "mitigated" status (a mitigation is a record, §4.5) and findings have no
 * pending-approval state, so those two don't line up one to one.
 */
export const THREAT_EXPOSURE_STATUS_ALIGNMENT: Readonly<Record<string, FindingStatus>> = {
  open: "open",
  in_progress: "in_progress",
  patched_unverified: "awaiting_validation",
  risk_requested: "open",
  risk_accepted: "accepted_risk",
  not_affected: "not_applicable",
  verified_fixed: "resolved",
  no_longer_seen: "resolved",
};
