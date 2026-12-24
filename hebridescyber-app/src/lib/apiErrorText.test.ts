// @vitest-environment node
// CLAUDE.md rule 31: a server error in a non-admin route must not send the
// error's own text to the browser. It names tables, columns and services, and
// a handled 500 never reaches Sentry. respondInternalError() does both jobs.
import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";

const API = path.resolve(__dirname, "../pages/api");

/** A 5xx answer whose body is built from an error's message. */
const RAW_ERROR = /\.status\(5\d\d\)\s*\.json\(\{[^;]*\.message\b/g;

/** Text these routes write themselves about a GitHub request, which the customer needs to fix their connection. */
const ALLOWED = new Set(["account/connect-repo.ts", "generate-fix-pr.ts"]);

function routes(dir: string): string[] {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const full = path.join(dir, e.name);
    return e.isDirectory() ? routes(full) : e.name.endsWith(".ts") ? [full] : [];
  });
}

describe("error text sent to customers", () => {
  const files = routes(API).map((f) => ({ name: path.relative(API, f).replace(/\\/g, "/"), source: fs.readFileSync(f, "utf8") }));

  it("never includes the error's own message on a server error", () => {
    expect(files.length).toBeGreaterThan(100);
    const raw = files.filter((f) => !f.name.startsWith("admin/") && !ALLOWED.has(f.name) && f.source.match(RAW_ERROR)).map((f) => f.name);
    expect(raw, "Use respondInternalError (src/lib/apiError.ts)").toEqual([]);
  });

  it("recognises the pattern it guards against", () => {
    expect('return res.status(500).json({ error: (err as Error).message });'.match(RAW_ERROR)).not.toBeNull();
    expect('return res.status(500).json({ error: "Try again" });'.match(RAW_ERROR)).toBeNull();
  });
});
