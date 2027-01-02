// The exposure state machine (docs/THREAT-WATCH.md §4.3): every status
// change goes through transitionExposure(), the engine's and people's alike.
// Pure. Phase 2 uses the engine edges; phase 5's API routes call the same
// function for people's edges and answer 409 when it refuses.
//
// Two axes: the verdict is what the evidence says (only the engine sets it);
// the status is where the fix stands. Status null means the asset has never
// been Exposed or Possibly exposed for this threat: there is nothing to fix.
//
// Engine edges (input "assessment"):
//   null            + Exposed / Possibly          → open            (opened)
//   open, in_progress, patched_unverified, risk_requested, risk_accepted
//                   + Not seen with fix evidence  → verified_fixed  (verified)
//                   + Not seen without it         → no_longer_seen  (closed: "No longer seen, not confirmed fixed")
//   verified_fixed  + Exposed                     → open            (reopened)
//   no_longer_seen  + Exposed / Possibly          → open            (reopened: the evidence returned)
//   anything        + Couldn't check              → unchanged       (rule 7: an error never moves a status)
// A verified fix is not reopened by Possibly exposed alone: positive fix
// evidence outranks a banner that later hides its version.
//
// People's edges (phase 5):
//   open → in_progress → patched_unverified; in_progress → open;
//   patched_unverified → in_progress; open / in_progress / patched_unverified
//   → risk_requested; risk_requested → risk_accepted (approved: a different
//   person, or a single-user account's typed self-approval, and an
//   accepted_until at most 90 days ahead) or → open (rejected);
//   risk_accepted → open when the acceptance expires.
//
// "Not affected" statements (phase 7b) share the request step:
//   open / in_progress / patched_unverified → risk_requested (kind not_affected)
//   → not_affected (approved by someone other than whoever asked: no
//   self-approval, even on a one-person account) or → open (rejected).
//   not_affected + Exposed on new evidence (a different evidence hash) → open
//   (reopened). Anything else leaves the statement standing.
// not_affected is not a fix and not closed: it is never counted as fixed, the
// retention job keeps it (it is what a VEX export reports), and it isn't
// open work either (SETTLED_STATUSES).
// People never set verified_fixed or no_longer_seen: only evidence does.
import type { Verdict } from "./reasons";

export const EXPOSURE_STATUSES = ["open", "in_progress", "patched_unverified", "verified_fixed", "no_longer_seen", "risk_requested", "risk_accepted", "not_affected"] as const;
export type ExposureStatus = (typeof EXPOSURE_STATUSES)[number];

export const STATUS_LABELS: Record<ExposureStatus, string> = {
  open: "Open",
  in_progress: "In progress",
  patched_unverified: "Patched, not yet confirmed",
  verified_fixed: "Fixed (confirmed)",
  no_longer_seen: "No longer seen, not confirmed fixed",
  risk_requested: "Risk acceptance requested",
  risk_accepted: "Risk accepted",
  not_affected: "Not affected (approved statement)",
};

/** Statuses that count as closed. */
export const CLOSED_STATUSES: ReadonlySet<ExposureStatus> = new Set(["verified_fixed", "no_longer_seen"]);

/** Nothing left to do: closed, or an approved "not affected" statement. Not the same as fixed. */
export const SETTLED_STATUSES: ReadonlySet<ExposureStatus> = new Set([...CLOSED_STATUSES, "not_affected"]);

/** Statuses whose deadline is running. An accepted risk's is paused until it expires. */
export const DEADLINE_STATUSES: readonly ExposureStatus[] = ["open", "in_progress", "patched_unverified", "risk_requested"];

/** What an approval request is for (threat_risk_acceptances.kind). */
export type ApprovalKind = "accept_risk" | "not_affected";

export const MAX_ACCEPTANCE_DAYS = 90;
/** What a sole user types to approve their own request (§6.3). */
export const SELF_APPROVE_PHRASE = "ACCEPT THE RISK";
const DAY_MS = 24 * 60 * 60 * 1000;

export type TransitionInput =
  | {
      type: "assessment";
      verdict: Verdict;
      fixEvidence: boolean;
      /** Evidence newer than the customer's "patched" still shows it Exposed. */
      patchDisproved?: boolean;
      /** The evidence hash differs from the row's: what reopens a "not affected" statement. */
      evidenceChanged?: boolean;
      /** Possibly exposed because an affected version was seen, not because the version is hidden. */
      affectedVersion?: boolean;
    }
  | { type: "set_status"; to: "open" | "in_progress" | "patched_unverified"; actor: string }
  | { type: "request_risk"; actor: string; kind?: ApprovalKind }
  | { type: "decide_risk"; approve: boolean; actor: string; requester: string; acceptedUntil?: string | null; now: string; selfApproval?: { soleUser: boolean; confirmed: boolean }; kind?: ApprovalKind }
  | { type: "expire_acceptance"; acceptedUntil: string | null; now: string };

export type TransitionEvent = {
  kind:
    | "opened"
    | "reopened"
    | "verified"
    | "closed"
    | "status_changed"
    | "risk_requested"
    | "risk_accepted"
    | "risk_rejected"
    | "acceptance_expired"
    | "not_affected_requested"
    | "not_affected_approved"
    | "not_affected_rejected";
  from: ExposureStatus | null;
  to: ExposureStatus | null;
};

export type TransitionRefusal = "invalid_transition" | "same_person" | "acceptance_until_required" | "acceptance_too_long";

export type TransitionResult = { ok: true; status: ExposureStatus | null; event: TransitionEvent | null } | { ok: false; code: TransitionRefusal; message: string };

const stay = (status: ExposureStatus | null): TransitionResult => ({ ok: true, status, event: null });
const move = (from: ExposureStatus | null, to: ExposureStatus, kind: TransitionEvent["kind"]): TransitionResult => ({ ok: true, status: to, event: { kind, from, to } });
const refuse = (code: TransitionRefusal, message: string): TransitionResult => ({ ok: false, code, message });
const invalid = (from: ExposureStatus | null, to: string) => refuse("invalid_transition", `An exposure can't go from ${from ?? "no status"} to ${to}.`);

const PEOPLE_EDGES: Record<"open" | "in_progress" | "patched_unverified", ReadonlyArray<ExposureStatus>> = {
  open: ["in_progress", "patched_unverified"],
  in_progress: ["open", "patched_unverified"],
  patched_unverified: ["in_progress"],
};

export function transitionExposure(current: ExposureStatus | null, input: TransitionInput): TransitionResult {
  switch (input.type) {
    case "assessment": {
      const { verdict } = input;
      if (verdict === "error") return stay(current);
      const affected = verdict === "exposed" || verdict === "possibly_exposed";
      if (current === null) return affected ? move(null, "open", "opened") : stay(null);
      // A hidden version doesn't undo a confirmed fix; an affected one that's back does, even when we can't be sure of it.
      if (current === "verified_fixed") return verdict === "exposed" || (verdict === "possibly_exposed" && input.affectedVersion) ? move(current, "open", "reopened") : stay(current);
      if (current === "no_longer_seen") return affected ? move(current, "open", "reopened") : stay(current);
      // A statement covers the evidence it was made on. New evidence of Exposed reopens it.
      if (current === "not_affected") return verdict === "exposed" && input.evidenceChanged ? move(current, "open", "reopened") : stay(current);
      if (affected) return current === "patched_unverified" && input.patchDisproved ? move(current, "in_progress", "status_changed") : stay(current);
      // Not seen on an open record: closes, and only fix evidence verifies it.
      return input.fixEvidence ? move(current, "verified_fixed", "verified") : move(current, "no_longer_seen", "closed");
    }
    case "set_status": {
      if (current !== "open" && current !== "in_progress" && current !== "patched_unverified") return invalid(current, input.to);
      return PEOPLE_EDGES[current].includes(input.to) ? move(current, input.to, "status_changed") : invalid(current, input.to);
    }
    case "request_risk": {
      if (current !== "open" && current !== "in_progress" && current !== "patched_unverified") return invalid(current, "risk_requested");
      return move(current, "risk_requested", input.kind === "not_affected" ? "not_affected_requested" : "risk_requested");
    }
    case "decide_risk": {
      const notAffected = input.kind === "not_affected";
      if (current !== "risk_requested") return invalid(current, input.approve ? (notAffected ? "not_affected" : "risk_accepted") : "open");
      if (!input.approve) return move(current, "open", notAffected ? "not_affected_rejected" : "risk_rejected");
      const self = input.actor === input.requester;
      if (notAffected) {
        // A statement goes to customers and auditors as fact: a second person
        // approves it, unless nobody else on the account could. Then it is
        // recorded as self-approved.
        if (self && !input.selfApproval?.soleUser) return refuse("same_person", "Someone other than the person who asked has to approve a \"not affected\" statement.");
        return move(current, "not_affected", "not_affected_approved");
      }
      if (self && !(input.selfApproval?.soleUser && input.selfApproval.confirmed)) {
        return refuse("same_person", "Someone other than the person who asked has to approve accepting this risk.");
      }
      if (!input.acceptedUntil || Number.isNaN(Date.parse(input.acceptedUntil))) return refuse("acceptance_until_required", "Say until when the risk is accepted.");
      const until = Date.parse(input.acceptedUntil);
      const now = Date.parse(input.now);
      if (until <= now || until - now > MAX_ACCEPTANCE_DAYS * DAY_MS) {
        return refuse("acceptance_too_long", `A risk can be accepted for at most ${MAX_ACCEPTANCE_DAYS} days.`);
      }
      return move(current, "risk_accepted", "risk_accepted");
    }
    case "expire_acceptance": {
      if (current !== "risk_accepted") return stay(current);
      if (input.acceptedUntil && Date.parse(input.acceptedUntil) > Date.parse(input.now)) return stay(current);
      return move(current, "open", "acceptance_expired");
    }
  }
}
