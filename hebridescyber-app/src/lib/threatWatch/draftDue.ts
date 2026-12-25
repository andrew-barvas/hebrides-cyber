// When a Threat Watch draft should be reviewed by. No server imports: the admin
// Threats tab shows it too. See draftQueue.ts.
const DAY_MS = 86_400_000;
export const REVIEW_WITHIN_DAYS = { exploited: 1, veryHighScore: 3, other: 14 } as const;
export const VERY_HIGH_SCORE = 9;

export type DraftDue = { waitingDays: number; daysLeft: number };

export function draftDue(d: { exploited: boolean; score: number | null; created_at: string }, now: Date): DraftDue {
  const waitingDays = Math.max(0, Math.floor((now.getTime() - Date.parse(d.created_at)) / DAY_MS));
  const within = d.exploited ? REVIEW_WITHIN_DAYS.exploited : (d.score ?? 0) >= VERY_HIGH_SCORE ? REVIEW_WITHIN_DAYS.veryHighScore : REVIEW_WITHIN_DAYS.other;
  return { waitingDays, daysLeft: within - waitingDays };
}

const days = (n: number) => `${n} day${n === 1 ? "" : "s"}`;
export const dueText = (daysLeft: number) => (daysLeft < 0 ? `${days(-daysLeft)} late` : daysLeft === 0 ? "due today" : `due in ${days(daysLeft)}`);
