// The rules and words of a retest, with no server imports, so the customer's
// page and the API agree on what is allowed and what is being agreed to.
import type { EngagementState } from "./exploitability/types";

/** As long as an offensive authorisation may last (082). */
export const RETEST_AUTHORITY_DAYS = 30;
const DAY_MS = 86_400_000;

export const RETEST_REQUEST_LABEL: Readonly<Record<string, string>> = {
  requested: "Waiting for our engineer",
  done: "Done",
  declined: "Not carried out",
  cancelled: "Cancelled",
};

/** The permission the customer gives by asking. Stored word for word with the request. */
export function retestPermission(hosts: string[], until: Date): string {
  return `I have the authority to allow this, and I give Hebrides Cyber permission to test the chosen findings again on ${hosts.join(", ")} until ${until.toISOString().slice(0, 10)}, under the rules of engagement we signed. I can cancel this at any time.`;
}

export const retestUntil = (now: Date): Date => new Date(now.getTime() + RETEST_AUTHORITY_DAYS * DAY_MS);

/** A finding is worth testing again unless it was already shown fixed, and hasn't come back, or was never real. */
export function canRetestItem(item: { outcome: string; retest_status: string }, returned = false): boolean {
  return item.outcome !== "false_positive" && (item.retest_status !== "fixed" || returned);
}

export type RetestTerms = { included: number; left: number; askBefore: string | null; problem: string | null };

/** How many retests are left, until when, and why one can't be asked for now (null when it can). */
export function retestTerms(input: { state: EngagementState; included: number; days: number; publishedAt: string | null; statuses: string[]; now: Date }): RetestTerms {
  const { state, included, days, publishedAt, statuses, now } = input;
  const used = statuses.filter((s) => s === "requested" || s === "done").length;
  const left = Math.max(0, included - used);
  const deadline = publishedAt ? Date.parse(publishedAt) + days * DAY_MS : null;
  const problem = ((): string | null => {
    if (state === "aborted") return "This engagement was stopped, so testing again needs a new engagement.";
    if (deadline === null) return "A retest can be asked for once the report is published.";
    if (statuses.includes("requested")) return "A retest is already waiting. You can ask for another once it is done.";
    if (left === 0) return included === 0 ? "Retests aren't included in this engagement." : `All ${included} retests in this engagement have been used.`;
    if (now.getTime() > deadline) return `Retests could be asked for until ${new Date(deadline).toISOString().slice(0, 10)}.`;
    return null;
  })();
  return { included, left, askBefore: deadline === null ? null : new Date(deadline).toISOString(), problem };
}
