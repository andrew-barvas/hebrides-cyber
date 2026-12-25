import { describe, expect, it } from "vitest";
import type { ClockJob } from "./jobClock";
import { punctuality } from "./jobPunctuality";

const job: ClockJob = { workflow: "x.yml", everyMinutes: 60, offsetMinutes: 0 };
const at = (time: string) => new Date(`2026-12-25T${time}Z`);
const run = (time: string, conclusion: string | null = "success") => ({ startedAt: at(time), conclusion });
const day = (runs: ReturnType<typeof run>[], from = "10:00:00", to = "14:00:00") => punctuality(job, runs, at(from), at(to));

describe("punctuality", () => {
  it("counts the turns that had a run within five minutes", () => {
    // 10:00 on time, 11:00 at the limit, 12:00 a second too late, 13:00 never.
    expect(day([run("10:00:30"), run("11:05:00"), run("12:05:01")])).toEqual({ due: 4, onTime: 2, longestGapMinutes: 115 });
  });

  it("counts a turn once, however many runs it had", () => {
    expect(day([run("10:01:00"), run("10:02:00")]).onTime).toBe(1);
  });

  it("doesn't count a run that was cancelled or skipped, but does count one that failed or is still going", () => {
    expect(day([run("10:00:30", "cancelled"), run("11:00:30", "skipped"), run("12:00:30", "failure"), run("13:00:30", null)]).onTime).toBe(2);
  });

  it("includes the first moment and leaves out the last", () => {
    expect(day([], "10:00:00", "12:00:00").due).toBe(2);
    expect(day([], "10:00:01", "12:00:00").due).toBe(1);
  });

  it("measures the longest gap to the ends of the period too, so a job that never ran shows it", () => {
    expect(day([]).longestGapMinutes).toBe(240);
    expect(day([run("10:30:00")]).longestGapMinutes).toBe(210);
  });
});
