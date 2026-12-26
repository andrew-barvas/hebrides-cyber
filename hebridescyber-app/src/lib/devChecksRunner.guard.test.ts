// The development checks can move to our own runner (docs/RUNBOOK.md 6.20). That
// runner must never serve a public repository, where anyone's pull request could
// run code on it, and must never be handed a secret.
import { readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { parse } from "yaml";

const WORKFLOWS = resolve(__dirname, "../../../.github/workflows");
const SWITCH = "${{ github.event.repository.private && vars.DEV_CHECKS_RUNNER || 'ubuntu-latest' }}";
const DEV_CHECKS = [
  "benchmark.yml local",
  "db-tests.yml db-tests",
  "dependency-audit.yml audit",
  "deploy.yml check",
  "sast-rules.yml rule-tests",
  "scan-worker-image.yml build",
  "terraform-security-scan.yml checkov",
];

type Workflow = { env?: unknown; permissions?: unknown; jobs: Record<string, Record<string, unknown>> };
const jobs = readdirSync(WORKFLOWS)
  .filter((f) => /\.ya?ml$/.test(f))
  .flatMap((file) => {
    const wf = parse(readFileSync(join(WORKFLOWS, file), "utf8")) as Workflow;
    return Object.entries(wf.jobs).map(([name, job]) => ({ id: `${file} ${name}`, wf, job, runsOn: JSON.stringify(job["runs-on"] ?? "") }));
  });
const ours = jobs.filter((j) => /self-hosted|vars\./.test(j.runsOn));

describe("our own runner", () => {
  it("takes the development checks and nothing else", () => {
    expect(ours.map((j) => j.id).sort()).toEqual(DEV_CHECKS);
  });

  it.each(ours.map((j) => [j.id, j] as const))("%s: only on a private repo, read-only, and without secrets", (_id, { wf, job }) => {
    expect(job["runs-on"]).toBe(SWITCH);
    expect(job.permissions ?? wf.permissions).toEqual({ contents: "read" });
    expect(JSON.stringify([wf.env ?? null, job])).not.toMatch(/\bsecrets\b/);
  });
});
