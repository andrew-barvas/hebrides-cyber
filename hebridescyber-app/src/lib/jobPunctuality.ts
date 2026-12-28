// How often each clock job really started when it was due (PL-05). Pure; the
// run history comes from src/scripts/measure-job-clock.ts.
import { latestSlot, type ClockJob } from "./jobClock";

export const ON_TIME_MINUTES = 5;

export type JobRun = { startedAt: Date; conclusion: string | null };
export type Punctuality = { due: number; onTime: number; longestGapMinutes: number };

/** The job's turns in [from, to), and how many had a run within five minutes. */
export function punctuality(job: ClockJob, runs: JobRun[], from: Date, to: Date): Punctuality {
  const every = job.everyMinutes * 60_000;
  const times = runs
    // A cancelled or skipped run did nothing.
    .filter((r) => r.conclusion !== "cancelled" && r.conclusion !== "skipped")
    .map((r) => r.startedAt.getTime())
    .sort((a, b) => a - b);
  let first = latestSlot(job, from).getTime();
  if (first < from.getTime()) first += every;
  let due = 0;
  let onTime = 0;
  for (let slot = first; slot < to.getTime(); slot += every) {
    due++;
    if (times.some((t) => t >= slot && t <= slot + ON_TIME_MINUTES * 60_000)) onTime++;
  }
  const marks = [from.getTime(), ...times.filter((t) => t >= from.getTime() && t <= to.getTime()), to.getTime()];
  const longestGap = Math.max(...marks.slice(1).map((t, i) => t - marks[i]));
  return { due, onTime, longestGapMinutes: Math.round(longestGap / 60_000) };
}
