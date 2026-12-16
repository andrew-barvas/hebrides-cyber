// KEV rechecks start scheduled-scans.yml between nightly runs. GitHub keeps one
// waiting run per concurrency group and drops the older, so a recheck run in
// the nightly group could cancel the night's scans.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

const workflow = (name: string) => readFileSync(join(process.cwd(), "..", ".github", "workflows", name), "utf8").replace(/\r\n/g, "\n");

describe("the recheck worker run", () => {
  it("is dispatched queue-only", () => {
    expect(workflow("emerging-threats.yml")).toMatch(/gh workflow run scheduled-scans\.yml .*-f skip_enqueue=true/);
  });

  it("waits in its own concurrency group and enqueues no scheduled scans", () => {
    const yml = workflow("scheduled-scans.yml");
    expect(yml).toContain("group: scheduled-scans${{ inputs.skip_enqueue && '-recheck' || '' }}");
    expect(yml).toMatch(/name: Enqueue scan jobs[^\n]*\n\s+if: \$\{\{ !inputs\.skip_enqueue \}\}/);
  });
});
