// The words for a flaw's likelihood and how it has moved (likelihood.ts), with
// nothing from the server, so any page can use them.
import { advisoryDate } from "./advisoryText";

/** The score it moved from, and the day (YYYY-MM-DD) it stood there. */
export type Movement = { from: number; since: string };

export const percentText = (score: number) => (score < 0.01 ? "under 1%" : `${Math.round(score * 100)}%`);

/** "Up from 2% on 25 Nov 2026 to 34% now.", or null when there is nothing to say. */
export function movedText(score: number | null, m: Movement | null | undefined): string | null {
  if (score === null || !m || percentText(score) === percentText(m.from)) return null;
  return `${score > m.from ? "Up" : "Down"} from ${percentText(m.from)} on ${advisoryDate(m.since)} to ${percentText(score)} now.`;
}
