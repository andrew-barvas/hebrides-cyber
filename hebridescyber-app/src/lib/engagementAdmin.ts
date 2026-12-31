// What the admin Engagements tab says and sends (Exploit, P-07). Pure, so the
// wording of every refusal and the date conversion are unit-tested. The routes
// under /api/engagements* decide; this only explains their answers to the analyst.
import { activeTestingEnabled } from "./activeTesting";
import type { ScopeHostRefusal, WindowProblem } from "./engagements";
import type { TransitionRefusal } from "./exploitability/scope/engagementState";

/** The one forward move from each state, straight from the state machine. Stopping is separate. */
export { NEXT_STATE } from "./exploitability/scope/engagementState";

/**
 * Said beside an engagement booked for active testing while that is switched off
 * (activeTesting.ts), so nobody reports a system as tested because a scan ran.
 */
export function passiveRunWarning(profile: "safe" | "exposure" | "offensive"): string | null {
  if (profile !== "offensive" || activeTestingEnabled()) return null;
  return "Active testing is switched off for the whole platform, so our scans of this engagement only look: they send no test input. Mark a test area done only if someone tested it by hand.";
}

/** Why a state change was refused, as the analyst should read it: what to do next. */
export const REFUSAL_TEXT: Readonly<Record<TransitionRefusal, string>> = {
  transition_not_allowed: "That isn't the next step from the engagement's current state.",
  second_approver_needed: "You set or changed this engagement's details, so someone else has to authorise it. Ask an admin who hasn't changed them to check it and move it on.",
  contract_not_signed: "Record the signed contract first.",
  contract_not_filed: "Record where the signed contract is filed first, in its document reference.",
  signed_in_future: "The contract or the rules of engagement has a signed date in the future. Correct it first.",
  roe_not_signed: "Record the signed rules of engagement first.",
  window_not_set: "Set the engagement window, with an end after its start, first.",
  expiry_not_set: "Set an expiry on or after the end of the engagement window first.",
  no_emergency_contact: "Add at least one emergency stop contact first.",
  no_included_hosts: "Add at least one in-scope host first.",
  domain_not_verified: "The customer hasn't verified ownership of this host's domain.",
  authorization_missing: "The customer hasn't signed a current authorisation for this host, linked to this engagement.",
  consent_out_of_date: "The window, testing times or exclusions have widened since the customer authorised this host. Ask them to read the new terms and authorise it again.",
  authorization_ends_before_window: "The customer's authorisation for this host ends before the engagement window does. Ask them to sign a new one that lasts until the window closes, or shorten the window.",
  paused: "Testing is paused. It has to be restarted first.",
  outside_window: "The engagement window isn't open now.",
  engagement_expired: "The engagement has expired.",
};

/** A refusal from PATCH /api/engagements/{id}, in words. Unknown reasons fall back to the route's own message. */
export function describeRefusal(body: { error?: unknown; reason?: unknown; host?: unknown }, fallback: string): string {
  const reason = typeof body.reason === "string" && Object.hasOwn(REFUSAL_TEXT, body.reason) ? REFUSAL_TEXT[body.reason as TransitionRefusal] : null;
  if (!reason) return typeof body.error === "string" ? body.error : fallback;
  return typeof body.host === "string" ? `${body.host}: ${reason}` : reason;
}

/** Every reason a move was refused, in words, when the route listed them. Empty when it didn't. */
export function describeBlockers(body: { blockers?: unknown } & Record<string, unknown>): string[] {
  if (!Array.isArray(body.blockers)) return [];
  return body.blockers.map((b) => (b && typeof b === "object" ? describeRefusal(b, "") : "")).filter(Boolean);
}

export const SCOPE_REFUSAL_TEXT: Readonly<Record<ScopeHostRefusal["reason"], string>> = {
  invalid_host: "not a valid host name",
  domain_not_verified: "the customer hasn't verified this domain, so it can't be in scope (it can still be excluded)",
  not_listed: "not on the scope list",
};

export const WINDOW_PROBLEM_TEXT: Readonly<Record<WindowProblem, string>> = {
  window_not_set: "Set the engagement's overall window first.",
  end_before_start: "Each testing window must end after it starts.",
  outside_engagement_window: "Each testing window must sit inside the engagement's overall window.",
};

/** Host names from a box the analyst typed or pasted into: one per line, or separated by commas or spaces. */
export function parseHosts(text: string): string[] {
  return [...new Set(text.split(/[\s,]+/).map((h) => h.trim().toLowerCase()).filter(Boolean))];
}

export const SHA256 = /^[0-9a-f]{64}$/;

/** An ISO timestamp as a `datetime-local` input value, in the browser's own time zone. Empty when unset or unreadable. */
export function toLocalInput(iso: string | null | undefined): string {
  if (!iso) return "";
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return "";
  const d = new Date(t);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

/** A `datetime-local` value (browser time zone) as the ISO timestamp the API takes, or null when empty or unreadable. */
export function fromLocalInput(value: string): string | null {
  if (!value.trim()) return null;
  const t = new Date(value).getTime();
  return Number.isNaN(t) ? null : new Date(t).toISOString();
}

/**
 * Which date inputs the analyst actually edited, compared with what they were when
 * the form opened, never with the stored timestamps. The database writes
 * timestamps in its own format ("+00:00", seconds kept) and the inputs hold whole
 * minutes, so comparing against the stored value would resend, and round, every
 * date on every save. `cleared` lists inputs that had a value and were emptied:
 * the API can change these dates but never unset them.
 */
export function editedDates<K extends string>(initial: Readonly<Record<K, string>>, current: Readonly<Record<K, string>>): { changes: Partial<Record<K, string>>; cleared: K[] } {
  const changes: Partial<Record<K, string>> = {};
  const cleared: K[] = [];
  for (const key of Object.keys(initial) as K[]) {
    if (current[key] === initial[key]) continue;
    const iso = fromLocalInput(current[key]);
    if (iso) changes[key] = iso;
    else if (initial[key] && !current[key].trim()) cleared.push(key);
  }
  return { changes, cleared };
}
