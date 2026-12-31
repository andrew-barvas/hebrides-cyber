// The checks before a merge or a release run side by side, and "Lint, typecheck,
// test" is the one job GitHub requires and the release waits for. A part that
// failed, was cancelled or never ran must never let it pass. This runs the real
// step from the workflow.
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { parse } from "yaml";

type Step = { name?: string; run?: string; env?: Record<string, string>; with?: Record<string, unknown> };
type Job = { name?: string; needs?: string | string[]; if?: string; steps: Step[]; strategy?: { "fail-fast"?: boolean; matrix: { part: number[] } } };
const jobs = parse(readFileSync(resolve(__dirname, "../../../.github/workflows/deploy.yml"), "utf8")).jobs as Record<string, Job>;
const gate = jobs.check;
const step = gate.steps.find((s) => s.name === "Every check passed?");
const PARTS = ["scope", "static", "unit", "coverage", "e2e"];

type Results = Partial<Record<string, string>>;
/** Runs the final step with these results. Anything not named succeeded. */
function run(results: Results = {}, { event = "pull_request", code = "true" } = {}) {
  const all = PARTS.map((p) => `${p}=${results[p] ?? "success"}`).join(" ");
  // -e, as GitHub runs a step's script.
  return spawnSync("bash", ["-e"], { input: step?.run, encoding: "utf8", env: { ...process.env, EVENT_NAME: event, CODE: code, RESULTS: all } }).status;
}

describe("the check a merge and a release wait for", () => {
  it("keeps the name GitHub requires, waits for every part, and always reports", () => {
    expect(gate.name).toBe("Lint, typecheck, test");
    expect([gate.needs].flat().sort()).toEqual([...PARTS].sort());
    // Without always(), a failed part would skip this job, and GitHub counts a skipped required check as passed.
    expect(gate.if).toBe("always()");
    expect(step?.env?.EVENT_NAME).toBe("${{ github.event_name }}");
    expect(step?.env?.CODE).toBe("${{ needs.scope.outputs.code }}");
    expect(step?.env?.RESULTS).toBe(PARTS.map((p) => `${p}=\${{ needs.${p}.result }}`).join(" "));
  });

  it("is what the release waits for", () => {
    expect([jobs.approve.needs].flat()).toContain("check");
    expect([jobs.deploy.needs].flat()).toContain("check");
  });

  it("passes when every part passed", () => {
    expect(run()).toBe(0);
  });

  it.each(PARTS.flatMap((p) => ["failure", "cancelled", "skipped"].map((r) => [p, r] as const)))("fails when %s ends as %s", (part, result) => {
    expect(run({ [part]: result })).not.toBe(0);
  });

  it("lets only the browser tests be skipped on a release, because they ran on the pull request", () => {
    expect(run({ e2e: "skipped" }, { event: "push" })).toBe(0);
    expect(run({ e2e: "failure" }, { event: "push" })).not.toBe(0);
    expect(run({ unit: "skipped" }, { event: "push" })).not.toBe(0);
  });

  it("passes a docs-only change with every part skipped, but not a failed one", () => {
    const skipped = { static: "skipped", unit: "skipped", coverage: "skipped", e2e: "skipped" };
    expect(run(skipped, { code: "false" })).toBe(0);
    expect(run({ ...skipped, unit: "failure" }, { code: "false" })).not.toBe(0);
    expect(run({ ...skipped, scope: "failure" }, { code: "" })).not.toBe(0);
  });
});

describe("the unit tests, split between machines", () => {
  const unit = jobs.unit;
  it("runs every part, and tells the splitter how many there are", () => {
    const parts = unit.strategy!.matrix.part;
    expect(parts).toEqual(parts.map((_, i) => i + 1));
    expect(unit.steps.map((s) => s.run ?? "").join("\n")).toContain(`--shard="$PART/${parts.length}"`);
  });

  it("holds the combined result to the coverage floor", () => {
    expect(jobs.coverage.needs).toContain("unit");
    expect(jobs.coverage.steps.some((s) => s.run?.includes("--merge-reports") && s.run.includes("--coverage"))).toBe(true);
  });
});
