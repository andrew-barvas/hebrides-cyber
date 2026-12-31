import { execFileSync } from "node:child_process";
import { expect, it } from "vitest";

it("puts one main area on a page: the root layout's", () => {
  const files = execFileSync("git", ["grep", "-lE", "<main\\b", "--", "src/app/*.tsx", "src/components/*.tsx"], { encoding: "utf8" });
  expect(files.trim().split(/\r?\n/).filter((f) => !f.includes(".test."))).toEqual(["src/app/layout.tsx"]);
});
