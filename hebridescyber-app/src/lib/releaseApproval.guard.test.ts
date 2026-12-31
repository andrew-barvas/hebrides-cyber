// A release waits for the owner when the GitHub environment "prod" has a
// required reviewer (launch item L-14). GitHub enforces that on the job named
// in `environment:` only, so every job that touches the live database or the
// live site has to come after the approve job, or it would run while the
// release still looked as if it was waiting.
import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import path from "node:path";
import { parse } from "yaml";

type Job = { needs?: string | string[]; environment?: string | { name: string }; steps?: unknown[]; if?: string; uses?: string; secrets?: unknown; "continue-on-error"?: unknown };
const file = path.resolve(process.cwd(), "../.github/workflows/deploy.yml");
const jobs = (parse(readFileSync(file, "utf8")) as { jobs: Record<string, Job> }).jobs;

const needs = (name: string): string[] => [jobs[name]?.needs ?? []].flat();
const after = (name: string): string[] => needs(name).flatMap((n) => [n, ...after(n)]);
const LIVE_SECRET = /secrets\.(DATABASE_URL|SUPABASE_SERVICE_ROLE_KEY|AZURE_STATIC_WEB_APPS_API_TOKEN)\b/;
const live = Object.keys(jobs).filter((name) => LIVE_SECRET.test(JSON.stringify(jobs[name])));

describe("release approval in deploy.yml", () => {
  it("finds the jobs that touch the live database or site", () => {
    expect(live).toEqual(expect.arrayContaining(["migration-check", "deploy"]));
  });

  it("asks for approval through the prod environment, once the checks have passed", () => {
    expect(jobs.approve?.environment).toBe("prod");
    expect(needs("approve")).toContain("check");
  });

  it.each(live)("%s waits for the approval", (name) => {
    expect(after(name)).toContain("approve");
  });

  it("keeps secrets out of the approve job: prod's own could replace the repository's", () => {
    expect(JSON.stringify(jobs.approve ?? {})).not.toContain("secrets.");
  });

  it("asks once: no other job names an environment", () => {
    expect(Object.keys(jobs).filter((name) => jobs[name].environment)).toEqual(["approve"]);
  });
});

// A migration can't be taken back once it has run on the live database, so a
// release runs the database tests itself and stops when they fail or can't run.
describe("database tests before a release", () => {
  const tests = parse(readFileSync(path.resolve(process.cwd(), "../.github/workflows/db-tests.yml"), "utf8")) as { on: Record<string, unknown>; jobs: Record<string, Job> };

  it("runs the same workflow a pull request does", () => {
    expect(jobs["db-tests"]?.uses).toBe("./.github/workflows/db-tests.yml");
    expect(Object.keys(tests.on)).toEqual(expect.arrayContaining(["workflow_call", "pull_request"]));
  });

  it("comes before the approval, and so before anything live", () => {
    expect(needs("approve")).toContain("db-tests");
    expect(live.length).toBeGreaterThan(0);
    for (const name of live) expect(after(name), name).toContain("db-tests");
  });

  it("runs on every release, and a failure is never waved through", () => {
    expect(jobs["db-tests"]?.if).toBe(jobs.approve?.if);
    for (const job of [jobs["db-tests"], ...Object.values(tests.jobs)]) expect(job?.["continue-on-error"]).toBeUndefined();
    // always(), failure() or !cancelled() would start a job although one it needs had failed.
    for (const name of ["approve", ...live]) expect(jobs[name]?.if, name).not.toMatch(/always\(|failure\(|cancelled\(/);
  });

  it("gives the tests no secrets", () => {
    expect(jobs["db-tests"]).toBeTruthy();
    expect(jobs["db-tests"]?.secrets).toBeUndefined();
    expect(JSON.stringify(tests)).not.toContain("secrets.");
  });

  it("doesn't also run them separately on master", () => {
    expect(Object.keys(tests.on)).not.toContain("push");
  });
});
