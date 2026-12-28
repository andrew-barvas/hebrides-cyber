// A release waits for the owner when the GitHub environment "prod" has a
// required reviewer (launch item L-14). GitHub enforces that on the job named
// in `environment:` only, so every job that touches the live database or the
// live site has to come after the approve job, or it would run while the
// release still looked as if it was waiting.
import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import path from "node:path";
import { parse } from "yaml";

type Job = { needs?: string | string[]; environment?: string | { name: string }; steps?: unknown[]; if?: string };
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
