// Decisions about a finding (accepted, doesn't apply, not an issue) whose end date
// is near, for the weekly email. When one ends, the finding is open again.
import type { FindingRow } from "./findingsView";

/** The email is weekly, so this must be over 7 or a decision could end unmentioned. */
export const ENDING_SOON_DAYS = 14;

export type EndingDecision = { host: string; title: string; endsOn: string };

/** Pure: soonest first. Snoozes are left out: coming back is the point of one. */
export function endingDecisions(rows: readonly Pick<FindingRow, "host" | "title" | "triage">[], now: Date): EndingDecision[] {
  const until = now.getTime() + ENDING_SOON_DAYS * 86_400_000;
  return rows
    .flatMap(({ host, title, triage }) => {
      const ends = triage && triage.state !== "snoozed" ? Date.parse(triage.expiresAt ?? "") : NaN;
      return ends > now.getTime() && ends <= until ? [{ host, title, endsOn: new Date(ends).toISOString().slice(0, 10) }] : [];
    })
    .sort((a, b) => a.endsOn.localeCompare(b.endsOn));
}
