// Runs our code scan (sast.ts) with the real opengrep and our own rule pack, on
// the example files that sit next to the rules. Skipped unless
// RUN_TOOL_INTEGRATION=1, as sast-rules.yml arranges: `opengrep test` there checks
// the rules, this checks the flags we pass and the JSON we read back.
//
// Only the download from GitHub is replaced, by a local git repository.
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { copyFile, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { execTool } from "../../lib/execTool";

const clone = vi.hoisted(() => ({ dir: "" }));
vi.mock("../../lib/repoClone", async (original) => ({
  ...(await original<typeof import("../../lib/repoClone")>()),
  withShallowClone: async (_repo: string, _token: string, _options: unknown, fn: (dir: string) => Promise<unknown>) => ({ ok: true, value: await fn(clone.dir) }),
}));

import { runSast } from "./sast";

const EXAMPLES = ["javascript/sql-injection.js", "python/deserialization.py", "php/injection.php"];

/** What the examples say must be found: a `ruleid:` comment names the rules the next line of code breaks. */
function expected(file: string, source: string): string[] {
  const found: string[] = [];
  let rules: string[] = [];
  source.split(/\r?\n/).forEach((line, i) => {
    const note = line.match(/^\s*(?:#|\/\/)\s*(ruleid|ok):\s*(.+)$/);
    if (note) {
      if (note[1] === "ruleid") rules.push(...note[2].split(",").map((r) => r.trim()));
    } else if (rules.length > 0) {
      found.push(...rules.map((r) => `${r} ${file}:${i + 1}`));
      rules = [];
    }
  });
  return found;
}

describe.skipIf(process.env.RUN_TOOL_INTEGRATION !== "1")("our code scan with the real opengrep", () => {
  let work: string;
  const scan = (rulesDir?: string) => runSast({ githubRepo: "example/shop", githubToken: "unused", rulesDir });

  beforeAll(async () => {
    work = await mkdtemp(join(tmpdir(), "hebridescyber-sast-"));
    clone.dir = join(work, "repo");
    for (const file of EXAMPLES) {
      await mkdir(join(clone.dir, file, ".."), { recursive: true });
      await copyFile(join(process.cwd(), "sast-rules", file), join(clone.dir, file));
    }
    // opengrep asks git which files to read, as it does in a real clone.
    await execTool("git", ["-C", clone.dir, "init", "--quiet"], { timeout: 30_000 });
    await execTool("git", ["-C", clone.dir, "add", "--all"], { timeout: 30_000 });
  }, 60_000);

  afterAll(async () => {
    await rm(work, { recursive: true, force: true });
  });

  it("finds every planted problem at its line, and nothing in the safe examples", async () => {
    const result = await scan();
    if (result.status !== "completed") throw new Error(`expected completed, got ${JSON.stringify(result)}`);
    const planted = (await Promise.all(EXAMPLES.map(async (f) => expected(f, await readFile(join(clone.dir, f), "utf8"))))).flat();
    expect(planted.length).toBeGreaterThan(5);
    expect(result.findings.map((f) => `${f.metadata?.ruleId} ${f.metadata?.file}:${f.metadata?.line}`).sort()).toEqual(planted.sort());
    expect(result.filesScanned).toBe(EXAMPLES.length);
    // Our own severity, weakness and advice survive the round trip.
    for (const f of result.findings) {
      expect(f.metadata?.cwe, f.title).not.toEqual([]);
      expect(f.remediation, f.title).toBeTruthy();
      expect(f.detail, f.title).toContain("Matched code:");
    }
  }, 300_000);

  it("is an error, not clean, when a rule can't be read", async () => {
    const broken = join(work, "broken-rules");
    await mkdir(broken);
    await writeFile(join(broken, "broken.yaml"), "rules:\n  - id: broken\n    languages: [python]\n    severity: ERROR\n    message: x\n    pattern: 'def ('\n");
    expect((await scan(broken)).status).toBe("error");
  }, 300_000);
});
