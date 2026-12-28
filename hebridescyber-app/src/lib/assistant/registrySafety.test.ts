// @vitest-environment node
// The assistant's tools may only read. This follows every import from the tool
// registry and the endpoint, and fails if anything it reaches can queue, start
// or stop a scan, or if a tool isn't marked read-only.
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { API_SCOPES, DEFAULT_KEY_SCOPES, LEGACY_SCOPES } from "../apiScopes";
import { TOOLS, describeTool } from "./tools";

const SRC = path.join(process.cwd(), "src");

function resolve(from: string, spec: string): string | null {
  const base = spec.startsWith("@/") ? path.join(SRC, spec.slice(2)) : spec.startsWith(".") ? path.resolve(path.dirname(from), spec) : null;
  if (!base) return null; // an npm package or Node itself
  const found = [base, `${base}.ts`, `${base}.tsx`, path.join(base, "index.ts"), path.join(base, "index.tsx")].find((p) => /\.tsx?$/.test(p) && existsSync(p));
  if (!found && !/\.(json|css)$/.test(base)) throw new Error(`${from} imports ${spec}, which this test can't find`);
  return found ?? null;
}

const code = (file: string) => readFileSync(file, "utf8").replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:])\/\/.*$/gm, "$1");

/** Every file that runs because `entry` was imported. Types alone don't run. */
function reachable(entry: string): string[] {
  const seen = new Set<string>();
  const todo = [entry];
  while (todo.length) {
    const file = todo.pop()!;
    if (seen.has(file)) continue;
    seen.add(file);
    const src = code(file).replace(/^\s*(?:import|export)\s+type\b[\s\S]*?from\s+["'][^"']+["'];?/gm, "");
    for (const m of src.matchAll(/(?:\bfrom\s+|\bimport\s*\(\s*|\brequire\s*\(\s*|^\s*import\s+)["']([^"']+)["']/gm)) {
      const next = resolve(file, m[1]);
      if (next) todo.push(next);
    }
  }
  return [...seen];
}

const FORBIDDEN: Array<[string, RegExp]> = [
  ["queues or changes a scan job", /from\(\s*["'`]scan_jobs["'`]\s*\)\s*\.\s*(?:insert|upsert|update|delete)\b/],
  ["creates or changes a scan", /from\(\s*["'`]scans["'`]\s*\)\s*\.\s*(?:insert|upsert|update|delete)\b/],
  ["starts the scan workflow", /\btriggerOnDemandWorkflow\b|\/dispatches\b/],
  ["runs a scan", /\bexecuteScan\b|\brunAllChecks\b/],
  ["asks for a recheck", /\b(?:requestRecheck|queueKevRechecks|executeFindingRecheck)\b/],
  // Fix advice quotes code that names child_process, so only a real import counts.
  ["runs a program", /^import\b.*["'](?:node:)?child_process["']|\bexecTool\s*\(/m],
];
const relative = (f: string) => path.relative(SRC, f).split(path.sep).join("/");
const offences = (entry: string) =>
  reachable(path.join(SRC, entry)).flatMap((f) => [
    ...FORBIDDEN.filter(([, re]) => re.test(code(f))).map(([what]) => `${relative(f)} ${what}`),
    ...(relative(f).startsWith("pages/api/") && relative(f) !== "pages/api/mcp.ts" ? [`${relative(f)} is another route`] : []),
  ]);

describe("what the assistant can reach", () => {
  it("catches the routes and modules that do start scans, so a pass means something", () => {
    expect(offences("pages/api/v1/scans.ts").join("\n")).toMatch(/queues or changes a scan job/);
    expect(offences("lib/kevRecheck/service.ts").join("\n")).toMatch(/queues or changes a scan job/);
    expect(offences("lib/threatWatch/recheck.ts").join("\n")).toMatch(/queues or changes a scan job/);
    expect(offences("lib/scanExecution.ts").length).toBeGreaterThan(0);
  });

  it("follows more than a handful of files", () => {
    const files = reachable(path.join(SRC, "lib/assistant/tools.ts")).map(relative);
    for (const f of ["lib/findingsView.ts", "lib/scanReportLoader.ts", "lib/threatWatch/exposureList.ts"]) expect(files).toContain(f);
  });

  it.each(["lib/assistant/tools.ts", "pages/api/mcp.ts"])("%s reaches nothing that starts, queues or changes a scan", (entry) => {
    expect(offences(entry)).toEqual([]);
  });
});

describe("the tools", () => {
  it("are all marked read-only", () => {
    expect(TOOLS.length).toBeGreaterThan(0);
    for (const t of TOOLS) expect(describeTool(t).annotations, t.name).toMatchObject({ readOnlyHint: true, destructiveHint: false });
  });

  it("each need a scope that only reads, and none that a tool list could widen", () => {
    for (const t of TOOLS) {
      expect(t.scopes.length, t.name).toBeGreaterThan(0);
      for (const s of t.scopes) {
        expect(API_SCOPES).toContain(s);
        expect(s, t.name).toMatch(/:read$/);
        expect(s, t.name).not.toBe("assistant:read"); // the endpoint asks for that itself
      }
    }
  });

  it("take only the arguments they name, each described", () => {
    for (const t of TOOLS) {
      const { inputSchema, description, name } = describeTool(t);
      expect(name).toMatch(/^[a-z_]{1,64}$/);
      expect(description.length).toBeGreaterThan(40);
      expect(inputSchema).toMatchObject({ type: "object", additionalProperties: false });
      for (const [arg, s] of Object.entries((inputSchema.properties ?? {}) as Record<string, { description?: string }>)) expect(s.description, `${name}.${arg}`).toBeTruthy();
    }
  });

  it("don't sound like they change anything, or name a service we don't sell", () => {
    const words = JSON.stringify(TOOLS.map(describeTool));
    expect(words).not.toMatch(/penetration|pen[- ]?test|exploit(?!ed)|engagement/i);
    for (const t of TOOLS) expect(t.name).not.toMatch(/start|run|create|update|delete|set_|recheck/);
  });
});

it("assistant:read is off unless someone adds it", () => {
  expect(API_SCOPES).toContain("assistant:read");
  expect(DEFAULT_KEY_SCOPES).not.toContain("assistant:read");
  expect(LEGACY_SCOPES).not.toContain("assistant:read");
});
