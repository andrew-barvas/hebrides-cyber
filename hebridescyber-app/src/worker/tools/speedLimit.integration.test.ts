// Measures whether each real program keeps to a speed limit, by the server's own
// count of what arrives. toolSpeed.ts marks a program `measured` only on this
// evidence: until then it is left out of any test that has a limit.
//
// A measured program that goes over fails here. The others only have their numbers
// printed, so that one can be promoted from a CI run where it is installed.
// Skipped unless RUN_TOOL_INTEGRATION=1.
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { execTool } from "@/lib/execTool";
import { busiestSecond } from "@/lib/pace";
import { PROGRAMS } from "@/lib/toolSpeed";

const heard: number[] = [];
const server = createServer((req, res) => {
  heard.push(performance.now());
  const url = new URL(req.url ?? "/", "http://x");
  res.setHeader("content-type", "text/html");
  // Something to try inputs on, and pages to follow. Encoded: only the count matters here.
  res.end(`<html><body>${encodeURIComponent(url.searchParams.get("q") ?? "")}<form action="/search"><input name="q"></form>${Array.from({ length: 40 }, (_, i) => `<a href="/p${i}?id=${i}">p</a>`).join("")}</body></html>`);
});
let site = "";
let dir = "";
beforeAll(async () => {
  await new Promise<void>((r) => void server.listen(0, "127.0.0.1", r));
  site = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  dir = await mkdtemp(path.join(tmpdir(), "speed-"));
  await writeFile(path.join(dir, "words.txt"), Array.from({ length: 200 }, (_, i) => `w${i}`).join("\n"));
  await writeFile(path.join(dir, "t.yaml"), `id: speed\ninfo:\n  name: Speed\n  author: us\n  severity: info\nhttp:\n  - method: GET\n    path:\n${Array.from({ length: 100 }, (_, i) => `      - "{{BaseURL}}/n${i}"`).join("\n")}\n    matchers:\n      - type: word\n        words: ["never here"]\n`);
});
afterAll(async () => {
  server.closeAllConnections();
  server.close();
  await rm(dir, { recursive: true, force: true });
});

/** What each is asked to do: enough to keep it sending for the whole measurement. */
const ASK: Record<string, () => string[]> = {
  dalfox: () => ["scan", `${site}/search?q=hello&${Array.from({ length: 12 }, (_, i) => `a${i}=1`).join("&")}`, "-f", "json", "--no-color"],
  nuclei: () => ["-u", site, "-t", path.join(dir, "t.yaml"), "-duc", "-silent"],
  katana: () => ["-u", site, "-d", "3", "-silent"],
  ffuf: () => ["-u", `${site}/FUZZ`, "-w", path.join(dir, "words.txt"), "-s"],
  sqlmap: () => ["-u", `${site}/item?id=1`, "--batch"],
};
const MEASURE_MS = 12_000;

/** The most that arrived in any second, or null when the program isn't installed. */
async function measure(name: string, perSecond: number): Promise<{ busiest: number; sent: number } | null> {
  heard.length = 0;
  try {
    await execTool(name, PROGRAMS[name].hold!(ASK[name](), perSecond), { timeout: MEASURE_MS, maxBuffer: 20 * 1024 * 1024 });
  } catch (err) {
    // Being cut off after MEASURE_MS is the plan.
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return null;
  }
  return { busiest: busiestSecond(heard), sent: heard.length };
}

const known = Object.entries(PROGRAMS).filter(([, p]) => p.hold);

describe.skipIf(process.env.RUN_TOOL_INTEGRATION !== "1")("the speed of the real programs", () => {
  it.each(known.filter(([, p]) => p.measured).flatMap(([name, p]) => [p.slowest ?? 1, 5, 20, 50].map((n) => [name, n] as const)))("%s keeps to %i a second", async (name, perSecond) => {
    const got = await measure(name, perSecond);
    console.log(`[speed] ${name} at ${perSecond}: ${JSON.stringify(got)}`);
    expect(got, "it isn't installed").not.toBeNull();
    // Enough to show it was going as fast as it was let.
    expect(got!.sent).toBeGreaterThanOrEqual(perSecond * 2);
    expect(got!.busiest).toBeLessThanOrEqual(perSecond);
  }, 60_000);

  it.each(known.filter(([, p]) => !p.measured))("%s: printed, not yet relied on", async (name, p) => {
    for (const n of [p.slowest ?? 1, 5, 20, 50]) console.log(`[speed] ${name} at ${n}: ${JSON.stringify(await measure(name, n))}`);
  }, 120_000);
});
