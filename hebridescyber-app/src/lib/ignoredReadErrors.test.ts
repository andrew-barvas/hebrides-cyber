// @vitest-environment node
// Supabase reports a failed read in its result instead of throwing. Code that
// takes only `data` (or `count`) sees "no rows" when the database is down:
// that is how a CI check passed on an unread scan, and a phishing campaign
// closed as "nobody clicked". Reads that already did this are counted in
// ignoredReadErrors.baseline.json, and the counts may only fall.
//
// If this fails on your change: take `error` too and act on it
// (respondInternalError in a route, a thrown error in a job). If you removed
// some, run with UPDATE_BASELINE=1 to lower the counts.
import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";

const SRC = path.resolve(__dirname, "..");
const BASELINE = path.join(__dirname, "ignoredReadErrors.baseline.json");
const ROOTS = ["lib", "worker", "scripts", "pages/api"];

/** `const { data: x } = await …` with no `error` taken. */
function ignoredReads(source: string): number {
  return [...source.matchAll(/(?:const|let) \{ ((?:data|count)\b[^=;]*?) \} = await/g)].filter((m) => !/\berror\b/.test(m[1])).length;
}

function sourceFiles(dir: string): string[] {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const full = path.join(dir, e.name);
    if (e.isDirectory()) return sourceFiles(full);
    return /\.tsx?$/.test(e.name) && !/\.test\.tsx?$/.test(e.name) ? [full] : [];
  });
}

describe("reads that ignore their error", () => {
  it("spots one, and leaves alone a read that takes the error", () => {
    expect(ignoredReads('const { data } = await db.from("a");\nconst { data: b, count } = await db.from("b");')).toBe(2);
    expect(ignoredReads('const { data, error } = await db.from("a");\nconst { data: b, error: bError } = await db.from("b");')).toBe(0);
  });

  it("are no more than before in any file, and the baseline is up to date", () => {
    const found: Record<string, number> = {};
    for (const file of ROOTS.flatMap((r) => sourceFiles(path.join(SRC, r))).sort()) {
      const count = ignoredReads(fs.readFileSync(file, "utf8"));
      if (count > 0) found[path.relative(SRC, file).replaceAll("\\", "/")] = count;
    }
    const baseline = fs.existsSync(BASELINE) ? (JSON.parse(fs.readFileSync(BASELINE, "utf8")) as Record<string, number>) : {};
    const over = Object.entries(found).filter(([file, n]) => n > (baseline[file] ?? 0));
    if (process.env.UPDATE_BASELINE && (over.length === 0 || !fs.existsSync(BASELINE))) {
      fs.writeFileSync(BASELINE, `${JSON.stringify(found, null, 2)}\n`);
      return;
    }
    expect(over).toEqual([]);
    expect(found).toEqual(baseline);
  });
});
