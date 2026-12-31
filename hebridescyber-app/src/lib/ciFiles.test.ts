import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { expect, it } from "vitest";

// /docs/ci is built for each visit, and the live package may not have public/
// beside it, so the page shows this copy. It has its own file so that
// UPDATE_CI_FILES=1 still works when a new template isn't in the copy yet.
it("keeps ciFiles.json equal to what /ci/<file> serves", () => {
  const served = Object.fromEntries(readdirSync("public/ci").sort().map((f) => [f, readFileSync(`public/ci/${f}`, "utf8").replace(/\r\n/g, "\n")]));
  if (process.env.UPDATE_CI_FILES) writeFileSync("src/lib/ciFiles.json", `${JSON.stringify(served, null, 2)}\n`);
  expect(JSON.parse(readFileSync("src/lib/ciFiles.json", "utf8")), "run this test with UPDATE_CI_FILES=1").toEqual(served);
});
