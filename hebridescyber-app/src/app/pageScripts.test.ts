import { execFileSync } from "node:child_process";
import { expect, it } from "vitest";

// A page built once has no nonce (src/proxy.ts), so the browser refuses every
// script on it: no menu, no theme switch, no copy buttons. /docs/ci and
// /docs/api shipped like that.
it("builds no page ahead of time", () => {
  const files = execFileSync("git", ["grep", "-lE", "dynamic = .force-static", "--", "src/app"], { encoding: "utf8" }).trim().split(/\r?\n/);
  expect(files.filter((f) => /\/(page|layout)\.tsx$/.test(f))).toEqual([]);
});
