// The dependable clock (PL-05): which job is due, and that a doubled, missed or
// failed tick starts each one once. The timetable is compared with the real
// workflow files, so the two can't drift.
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { parse } from "yaml";
import { CLOCK_JOBS, latestSlot, runClockTick, type ClockJob } from "./jobClock";

const WORKFLOWS = resolve(__dirname, "../../../.github/workflows");
const at = (iso: string) => new Date(iso);

/** Minutes past midnight UTC at which a simple cron line fires. */
function cronMinutes(cron: string): number[] {
  const [m, h] = cron.split(" ");
  const match = (field: string, value: number) => field === "*" || (field.startsWith("*/") ? value % Number(field.slice(2)) === 0 : Number(field) === value);
  return Array.from({ length: 1440 }, (_, i) => i).filter((i) => match(m, i % 60) && match(h, Math.floor(i / 60)));
}

describe("the timetable", () => {
  it.each(CLOCK_JOBS.map((j) => [j.workflow, j] as const))("%s matches its own cron, can be started, and runs one at a time", (file, job) => {
    const wf = parse(readFileSync(join(WORKFLOWS, file), "utf8"));
    const ours = Array.from({ length: 1440 }, (_, i) => i).filter((i) => i % job.everyMinutes === job.offsetMinutes);
    expect(cronMinutes(wf.on.schedule[0].cron)).toEqual(ours);
    expect(wf.on).toHaveProperty("workflow_dispatch");
    // Two copies at once could email a customer twice.
    expect(wf.concurrency).toMatchObject({ "cancel-in-progress": false });
    expect(wf.concurrency.group).toBeTruthy();
  });
});

describe("latestSlot", () => {
  const job: ClockJob = { workflow: "x.yml", everyMinutes: 60, offsetMinutes: 41 };
  it("is the last time the job was due, including this very minute", () => {
    expect(latestSlot(job, at("2026-12-25T10:40:59Z"))).toEqual(at("2026-12-25T09:41:00Z"));
    expect(latestSlot(job, at("2026-12-25T10:41:00Z"))).toEqual(at("2026-12-25T10:41:00Z"));
  });
  it("crosses midnight for a daily job", () => {
    expect(latestSlot({ ...job, everyMinutes: 1440, offsetMinutes: 180 }, at("2026-12-25T02:59:00Z"))).toEqual(at("2026-12-24T03:00:00Z"));
  });
});

describe("runClockTick", () => {
  const jobs: ClockJob[] = [
    { workflow: "ten.yml", everyMinutes: 10, offsetMinutes: 0 },
    { workflow: "hourly.yml", everyMinutes: 60, offsetMinutes: 15 },
  ];
  // Migration 132's rules; tests/db/jobClock.db.test.ts proves the real ones.
  let rows: Map<string, { slot: number; claimed: number; started: boolean }>;
  let now: Date;
  const store = {
    claim: vi.fn(async (workflow: string, slot: Date) => {
      const row = rows.get(workflow);
      const free = !row || row.slot < slot.getTime() || (row.slot === slot.getTime() && !row.started && now.getTime() - row.claimed >= 90_000);
      if (free) rows.set(workflow, { slot: slot.getTime(), claimed: now.getTime(), started: false });
      return free;
    }),
    started: vi.fn(async (workflow: string) => {
      rows.get(workflow)!.started = true;
    }),
  };
  const dispatch = vi.fn<(workflow: string) => Promise<boolean>>();
  const tick = (iso: string) => {
    now = at(iso);
    return runClockTick({ store, dispatch, now, jobs, env: {} });
  };
  beforeEach(() => {
    rows = new Map();
    dispatch.mockReset().mockResolvedValue(true);
  });

  it("starts what is due, once, however often the tick arrives", async () => {
    expect(await tick("2026-12-25T10:16:00Z")).toEqual({ started: ["ten.yml", "hourly.yml"], failed: [] });
    expect(await Promise.all([tick("2026-12-25T10:16:00Z"), tick("2026-12-25T10:18:00Z")])).toEqual([{ started: [], failed: [] }, { started: [], failed: [] }]);
    expect(await tick("2026-12-25T10:20:00Z")).toEqual({ started: ["ten.yml"], failed: [] });
    expect(dispatch).toHaveBeenCalledTimes(3);
  });

  it("starts each job once after missed ticks, not once per missed turn", async () => {
    await tick("2026-12-25T10:16:00Z");
    dispatch.mockClear();
    expect((await tick("2026-12-25T15:16:00Z")).started).toEqual(["ten.yml", "hourly.yml"]);
    expect(dispatch).toHaveBeenCalledTimes(2);
  });

  it("tries a failed start again on a later tick, and keeps the others going", async () => {
    dispatch.mockImplementation(async (w) => w !== "ten.yml");
    expect(await tick("2026-12-25T10:16:00Z")).toEqual({ started: ["hourly.yml"], failed: ["ten.yml"] });
    dispatch.mockReset().mockResolvedValue(true);
    expect(await tick("2026-12-25T10:18:00Z")).toEqual({ started: ["ten.yml"], failed: [] });
  });

  it("reports a job whose claim can't be read, instead of starting it or stopping the rest", async () => {
    store.claim.mockRejectedValueOnce(new Error("db down"));
    expect(await tick("2026-12-25T10:16:00Z")).toEqual({ started: ["hourly.yml"], failed: ["ten.yml"] });
  });

  it("leaves out a job whose own switch is off", async () => {
    const gated = [{ ...jobs[0], onlyIf: "PHISHING_ENABLED" }];
    now = at("2026-12-25T10:16:00Z");
    expect(await runClockTick({ store, dispatch, now, jobs: gated, env: {} })).toEqual({ started: [], failed: [] });
    expect((await runClockTick({ store, dispatch, now, jobs: gated, env: { PHISHING_ENABLED: "true" } })).started).toEqual(["ten.yml"]);
  });
});
