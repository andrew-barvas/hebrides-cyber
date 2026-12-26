// One set of words for "is it fixed?", over the three products' own statuses:
// scan findings (findingStatus.ts), threat exposures (threatWatch/transitions.ts)
// and penetration-test findings (engagement reports and migration 118). Nothing
// is stored here; each product keeps its own status and this reads it. Pure.
//
// The rule that matters: "confirmed fixed" always means we checked. A person can
// only ever say "fixed, not checked yet".
import type { RetestStatus } from "./engagementReportRules";
import type { FindingStatus } from "./findingStatus";
import type { ExposureStatus } from "./threatWatch/transitions";

export const FIX_STATE_LABELS = {
  open: "Open",
  assigned: "Assigned",
  in_progress: "In progress",
  fixed_unchecked: "Fixed, not checked yet",
  confirmed_fixed: "Confirmed fixed",
  // Threats only: it went, but we have no evidence that a fix is why.
  no_longer_seen: "No longer seen",
  risk_accepted: "Risk accepted",
  not_affected: "Not affected",
} as const;
export type FixState = keyof typeof FIX_STATE_LABELS;

/** Something is still to be done or checked. */
export const UNFINISHED: ReadonlySet<FixState> = new Set(["open", "assigned", "in_progress", "fixed_unchecked"]);

const waiting = (assigned: boolean): FixState => (assigned ? "assigned" : "open");

export function scanFixState(f: { status: FindingStatus; assigned: boolean; stillDetected?: boolean }): FixState {
  switch (f.status) {
    case "resolved":
      return "confirmed_fixed";
    case "awaiting_validation":
      // A scan since then still saw it, so the claim didn't hold.
      return f.stillDetected ? "in_progress" : "fixed_unchecked";
    case "in_progress":
    case "mitigated": // reduced, but the issue itself is still there
      return "in_progress";
    case "accepted_risk":
      return "risk_accepted";
    case "false_positive":
    case "not_applicable":
      return "not_affected";
    default:
      return waiting(f.assigned);
  }
}

export function exposureFixState(status: ExposureStatus, assigned: boolean): FixState {
  switch (status) {
    case "verified_fixed":
      return "confirmed_fixed";
    case "patched_unverified":
      return "fixed_unchecked";
    case "in_progress":
    case "no_longer_seen":
    case "risk_accepted":
    case "not_affected":
      return status;
    default: // open, or a risk decision nobody has made yet
      return waiting(assigned);
  }
}

export const TEST_WORK_STATUSES = ["open", "in_progress", "fixed"] as const;
export type TestWorkStatus = (typeof TEST_WORK_STATUSES)[number];

export function testFixState(f: { retest: RetestStatus; retestedAt: string | null; work: { status: TestWorkStatus; status_at: string } | null; assigned: boolean; /** When a scan saw it again after the retest that showed it fixed. */ returnedAt?: string | null }): FixState {
  if (f.retest === "fixed") {
    if (!f.returnedAt) return "confirmed_fixed";
    // What was said before it came back is about the last time.
    const since = f.work && Date.parse(f.work.status_at) > Date.parse(f.returnedAt) ? f.work.status : "open";
    return since === "fixed" ? "fixed_unchecked" : since === "in_progress" ? "in_progress" : waiting(f.assigned);
  }
  if (f.work?.status === "fixed") {
    // A retest since then still found it, so the claim didn't hold.
    const disproved = f.retest === "still_present" && f.retestedAt !== null && Date.parse(f.retestedAt) >= Date.parse(f.work.status_at);
    return disproved ? "in_progress" : "fixed_unchecked";
  }
  return f.work?.status === "in_progress" ? "in_progress" : waiting(f.assigned);
}
