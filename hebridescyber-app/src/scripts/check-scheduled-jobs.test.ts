// Every scheduled workflow is watched, and one that stops succeeding is noticed
// (docs/WORKFLOWS.md, "Schedule watchdog"). Reads the real workflow files, so a
// new cron job can't be added without saying how late it may be.
import { readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { parse } from "yaml";
import { JOBS, QUEUE_ONLY_TITLE, UNWATCHED, checkClock, checkJobs, issueBody, judge, syncIssue } from "./check-scheduled-jobs.mjs";

const WORKFLOWS = resolve(__dirname, "../../../.github/workflows");
const now = new Date("2026-12-24T12:00:00Z");
const hoursAgo = (h: number) => new Date(now.getTime() - h * 3_600_000).toISOString();
const run = (h: number, conclusion: string | null = "success") => ({ created_at: hoursAgo(h), conclusion });
const job = { file: "daily.yml", maxHours: 48, what: "A daily job" };
const active = { state: "active", created_at: hoursAgo(5000) };

const scheduled = readdirSync(WORKFLOWS)
  .filter((f) => f.endsWith(".yml"))
  .flatMap((file) => {
    const crons = (parse(readFileSync(join(WORKFLOWS, file), "utf8"))?.on?.schedule ?? []) as Array<{ cron: string }>;
    return crons.length ? [{ file, crons: crons.map((c) => c.cron) }] : [];
  });

describe("the list of watched jobs", () => {
  it("names every workflow with a schedule, and nothing else", () => {
    expect(scheduled.length).toBeGreaterThan(20);
    expect([...JOBS.map((j) => j.file), ...Object.keys(UNWATCHED)].sort()).toEqual(scheduled.map((s) => s.file).sort());
  });

  it("allows each job at least one missed turn, and never more than two", () => {
    for (const { file, crons } of scheduled) {
      const found = JOBS.find((j) => j.file === file);
      if (!found) continue;
      const [, , dayOfMonth, , dayOfWeek] = crons[0].split(" ");
      const interval = dayOfMonth !== "*" ? 31 * 24 : dayOfWeek !== "*" ? 7 * 24 : 24;
      expect(found.maxHours, file).toBeGreaterThan(interval);
      expect(found.maxHours, file).toBeLessThanOrEqual(interval * 2);
    }
  });
});

describe("judge", () => {
  it("is happy with a recent success, whatever came after it", () => {
    expect(judge(job, active, [run(1, "failure"), run(20)], now)).toBeNull();
    expect(judge(job, active, [run(0, null), run(20)], now)).toBeNull();
  });

  it("says a job is failing when its runs since the last success failed", () => {
    expect(judge(job, active, [run(5, "failure"), run(29, "timed_out"), run(60)], now)).toMatch(/failed.*2 runs.*2\.5 days/i);
  });

  it("says a job hasn't run when nothing started", () => {
    expect(judge(job, active, [run(72)], now)).toMatch(/hasn't run.*3 days/i);
  });

  it("counts a job that has never succeeded from when it was added", () => {
    expect(judge(job, { state: "active", created_at: hoursAgo(10) }, [], now)).toBeNull();
    expect(judge(job, active, [], now)).toMatch(/never succeeded/i);
  });

  it("notices a workflow GitHub switched off, or that is missing", () => {
    expect(judge(job, { ...active, state: "disabled_inactivity" }, [run(1)], now)).toMatch(/switched off/i);
    expect(judge(job, undefined, [], now)).toMatch(/not found/i);
  });

  it("leaves a job alone while its own setting keeps it off", () => {
    expect(judge(job, active, [run(3, "skipped"), run(500)], now)).toBeNull();
  });
});

type Call = { method: string; path: string; body?: Record<string, unknown> };
function fakeApi(answers: (c: Call) => unknown) {
  const calls: Call[] = [];
  const api = vi.fn(async (method: string, path: string, body?: Record<string, unknown>) => {
    calls.push({ method, path, body });
    return answers({ method, path, body });
  });
  return { api, calls, writes: () => calls.filter((c) => c.method !== "GET") };
}

describe("checkJobs", () => {
  it("counts scheduled and hand-started runs together, newest first", async () => {
    const { api } = fakeApi(({ path }) => {
      if (path.includes("/actions/workflows?")) return { workflows: [{ path: ".github/workflows/daily.yml", ...active }] };
      if (path.includes("event=schedule")) return { workflow_runs: [run(70)] };
      return { workflow_runs: [run(2)] };
    });
    expect(await checkJobs(api, [job], now)).toEqual([]);
  });

  it("doesn't count a run that only worked the queue as the daily scans", async () => {
    const { api } = fakeApi(({ path }) => {
      if (path.includes("/actions/workflows?")) return { workflows: [{ path: ".github/workflows/daily.yml", ...active }] };
      if (path.includes("event=schedule")) return { workflow_runs: [{ ...run(70), display_title: "Scheduled Scans" }] };
      return { workflow_runs: [{ ...run(2), display_title: QUEUE_ONLY_TITLE }] };
    });
    expect(await checkJobs(api, [job], now)).toEqual([expect.objectContaining({ file: "daily.yml", problem: expect.stringMatching(/hasn't run/i) })]);
  });

  it("fails rather than calling a job fine when GitHub can't be read", async () => {
    const { api } = fakeApi(() => {
      throw new Error("503");
    });
    await expect(checkJobs(api, [job], now)).rejects.toThrow("503");
  });
});

describe("the jobs the watchdog starts when they're overdue", () => {
  const watchdog = parse(readFileSync(join(WORKFLOWS, "schedule-watchdog.yml"), "utf8"));
  const script = String(watchdog.jobs.kick.steps[0].run);
  const kicks = new Map([...script.matchAll(/\bkick (\S+\.yml) (\d+)$/gm)].map((m) => [m[1], Number(m[2])]));

  it("covers every job a customer waits on", () => {
    expect(Object.fromEntries(kicks)).toEqual({
      "emerging-threats.yml": 180,
      "scan-windows.yml": 60,
      "uptime-sync.yml": 30,
      "webhook-deliveries.yml": 30,
      "scheduled-reports.yml": 60,
      "scheduled-scans.yml": 26 * 60,
    });
  });

  it("only starts jobs that run one copy at a time and can be started by hand", () => {
    for (const file of kicks.keys()) {
      const workflow = parse(readFileSync(join(WORKFLOWS, file), "utf8"));
      expect(workflow.concurrency, file).toBeTruthy();
      expect(Object.keys(workflow.on), file).toContain("workflow_dispatch");
    }
  });

  it("can tell the daily scans from a run that only worked the queue", () => {
    const scans = parse(readFileSync(join(WORKFLOWS, "scheduled-scans.yml"), "utf8"));
    expect(scans["run-name"]).toBe(`\${{ inputs.skip_enqueue && '${QUEUE_ONLY_TITLE}' || 'Scheduled Scans' }}`);
    expect(script).toContain(`.displayTitle != "${QUEUE_ONLY_TITLE}"`);
  });
});

describe("what wakes the watchdog", () => {
  const read = (file: string) => parse(readFileSync(join(WORKFLOWS, file), "utf8"));
  const watchdog = read("schedule-watchdog.yml");

  // GitHub matches these by the workflow's name, and says nothing when one is wrong.
  it("is every other scheduled job finishing, by its exact name", () => {
    const names = scheduled.filter((s) => s.file !== "schedule-watchdog.yml").map((s) => read(s.file).name);
    expect(new Set(names).size).toBe(names.length);
    expect([...watchdog.on.workflow_run.workflows].sort()).toEqual(names.sort());
  });

  it("is never itself, or a run that a pull request or a push started", () => {
    expect(watchdog.on.workflow_run.workflows).not.toContain(watchdog.name);
    expect(watchdog.on.workflow_run.branches).toEqual(["master"]);
    for (const job of Object.values<{ if: string }>(watchdog.jobs)) {
      expect(job.if).toBe("${{ github.event_name != 'workflow_run' || github.event.workflow_run.event == 'schedule' }}");
    }
  });
});

describe("syncIssue", () => {
  const problem = { file: "daily.yml", what: "A daily job", problem: "It hasn't run for 3 days." };
  const open = (problems: Array<typeof problem>) => [{ number: 7, body: issueBody(problems) }];

  it("opens one issue for a new problem", async () => {
    const { api, writes } = fakeApi(({ method }) => (method === "GET" ? [] : { number: 8 }));
    expect(await syncIssue(api, [problem])).toBe("opened");
    const issue = writes().find((w) => w.path === "/issues");
    expect(issue?.body?.labels).toEqual(["scheduled-jobs"]);
    expect(String(issue?.body?.body)).toContain("daily.yml");
  });

  it("says nothing more while the same jobs are late", async () => {
    const { api, writes } = fakeApi(() => open([{ ...problem, problem: "It hasn't run for 2 days." }]));
    expect(await syncIssue(api, [problem])).toBe("unchanged");
    expect(writes()).toEqual([]);
  });

  it("comments when the list changes, and closes when all is well", async () => {
    const second = { ...problem, file: "weekly.yml" };
    const changed = fakeApi(({ method }) => (method === "GET" ? open([problem]) : {}));
    expect(await syncIssue(changed.api, [problem, second])).toBe("updated");
    expect(changed.writes().map((w) => [w.method, w.path])).toEqual([["PATCH", "/issues/7"], ["POST", "/issues/7/comments"]]);

    const fixed = fakeApi(({ method }) => (method === "GET" ? open([problem]) : {}));
    expect(await syncIssue(fixed.api, [])).toBe("closed");
    expect(fixed.writes().at(-1)).toMatchObject({ method: "PATCH", path: "/issues/7", body: { state: "closed" } });
  });

  it("does nothing when all is well and no issue is open", async () => {
    const { api, writes } = fakeApi(() => []);
    expect(await syncIssue(api, [])).toBe("unchanged");
    expect(writes()).toEqual([]);
  });
});

describe("checkClock", () => {
  const dispatched = (minutes: number | null) => vi.fn(async () => ({ workflow_runs: minutes === null ? [] : [{ created_at: hoursAgo(minutes / 60), conclusion: "success" }] }));

  it("is quiet while the clock is starting jobs", async () => {
    const api = dispatched(12);
    expect(await checkClock(api, now)).toEqual([]);
    expect(api).toHaveBeenCalledWith("GET", "/actions/workflows/uptime.yml/runs?event=workflow_dispatch&per_page=1");
  });

  it("says so when it hasn't started anything for an hour, or ever", async () => {
    for (const minutes of [61, null]) {
      expect(await checkClock(dispatched(minutes), now)).toEqual([expect.objectContaining({ file: "job-clock", problem: expect.stringMatching(/stopped/i) })]);
    }
  });
});
