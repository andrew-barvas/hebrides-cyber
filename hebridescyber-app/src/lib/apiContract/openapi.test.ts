// The published API contract matches the code: every /api/v1 route and method
// is in it, with the scope the route really asks for and every status it can
// send. Response fields are checked where the routes run for real, in
// src/__tests__/api/v1 (expectContract).
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { describe, expect, it } from "vitest";
import { API_SCOPES } from "../apiScopes";
import { FILTER_KEYS } from "../threatWatch/filters";
import { buildScanReport, pendingScanReport } from "../scanReport";
import { NOTICE_MONTHS, OPERATIONS, buildOpenApi } from "./openapi";
import { scanReportSchema } from "./schemas";
import { expectContract, undocumentedFields } from "./testContract";

const DIR = join(process.cwd(), "src", "pages", "api", "v1");
const files = (dir: string): string[] => readdirSync(dir).flatMap((n) => (statSync(join(dir, n)).isDirectory() ? files(join(dir, n)) : [join(dir, n)]));
const code = (file: string) => readFileSync(file, "utf8").replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:])\/\/.*$/gm, "$1");

const routes = files(DIR).map((file) => {
  const src = code(file);
  const path = `/api/v1/${relative(DIR, file).split(sep).join("/")}`.replace(/\.ts$/, "").replace(/\/index$/, "").replace(/\[(\w+)\]/g, "{$1}");
  const open = src.match(/threatsApiOpen\(req, res, \[([^\]]*)\]\)/)?.[1];
  const methods = open ? [...open.matchAll(/"(\w+)"/g)].map((m) => m[1]) : [...src.matchAll(/req\.method [!=]== "(\w+)"/g)].map((m) => m[1]);
  return {
    path,
    methods: [...new Set(methods)].map((m) => m.toLowerCase()).sort(),
    scopes: [...new Set([...src.matchAll(/"((?:scans|findings|threats|summary|sites|devices|software|engagements|activity):(?:read|write))"/g)].map((m) => m[1]))].sort(),
    statuses: [...new Set([...src.matchAll(/\.status\((\d{3})\)/g)].map((m) => Number(m[1])))].filter((s) => s !== 405 && s !== 500),
  };
});
const doc = buildOpenApi("https://www.hebridescyber.co.uk/", OPERATIONS) as { servers: Array<{ url: string }>; paths: Record<string, Record<string, { parameters: Array<{ name: string; in: string }>; responses: Record<string, unknown> }>>; components: { responses: Record<string, unknown> } };

/** For /api/mcp, which isn't one of these routes: it describes its own tools (src/lib/assistant). */
const ASSISTANT = "assistant:read";

describe("the API contract", () => {
  it("has every route and method, and no others", () => {
    expect(routes.length).toBeGreaterThanOrEqual(17);
    const described = Object.entries(doc.paths).map(([path, ops]) => [path, Object.keys(ops).sort()]);
    expect(Object.fromEntries(described)).toEqual(Object.fromEntries(routes.map((r) => [r.path, r.methods])));
  });

  it("asks for the scope each route asks for", () => {
    for (const r of routes) expect([...new Set(OPERATIONS.filter((o) => o.path === r.path).map((o) => o.scope))].sort(), r.path).toEqual(r.scopes);
    expect([...new Set(OPERATIONS.map((o) => o.scope))].sort()).toEqual(API_SCOPES.filter((s) => s !== ASSISTANT).sort());
  });

  it("lists every status a route sends itself", () => {
    for (const r of routes) {
      const listed = new Set(OPERATIONS.filter((o) => o.path === r.path).flatMap((o) => [o.ok.status, ...(o.unchanged ? [200] : []), ...o.errors]));
      expect(r.statuses.filter((s) => !listed.has(s as 200)), r.path).toEqual([]);
    }
  });

  it("lists the 401 and 403 every route can send for its key", () => {
    for (const o of OPERATIONS) expect(o.errors, o.id).toEqual(expect.arrayContaining([401, 403]));
  });

  it("names every path parameter and exposure filter, and points only at things that exist", () => {
    for (const [path, ops] of Object.entries(doc.paths)) {
      for (const op of Object.values(ops)) {
        expect(op.parameters.filter((p) => p.in === "path").map((p) => p.name)).toEqual([...path.matchAll(/\{(\w+)\}/g)].map((m) => m[1]));
      }
    }
    expect(doc.paths["/api/v1/threats/exposures"].get.parameters.map((p) => p.name)).toEqual([...FILTER_KEYS, "sort", "limit", "cursor"]);
    for (const [, name] of JSON.stringify(doc).matchAll(/#\/components\/responses\/(\w+)/g)) expect(doc.components.responses).toHaveProperty(name);
    expect(new Set(OPERATIONS.map((o) => o.id)).size).toBe(OPERATIONS.length);
    expect(doc.servers).toEqual([{ url: "https://www.hebridescyber.co.uk" }]);
  });

  it("doesn't promise that no field will ever be added", () => {
    expect(JSON.stringify(doc)).not.toContain('"additionalProperties":false');
  });
});

describe("the scan report", () => {
  const scan = { id: "s1", owner: "o1", target_url: "https://shop.example.com", status: "completed", created_at: "2026-12-24T00:00:00.000Z" };
  const finding = {
    checkId: "webapp.vulnerable-js:jquery", severity: "high" as const, title: "Old jQuery", detail: "…", remediation: "Update it", cveIds: ["CVE-2020-11022"],
    corroboratedBy: [{ tool: "nuclei", checkId: "nuclei.x", title: "x" }], fixDifficulty: "easy", estimatedFixMinutes: 15,
    threatIntel: { knownExploited: true, kevCveIds: ["CVE-2020-11022"], ransomware: true, epss: 0.5, epssPercentile: 0.9 },
  };

  it("is described field for field, finished or not", () => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const report = buildScanReport(scan, { results: { findings: [finding as any] }, summary: "s", score: 70, created_at: scan.created_at }, []);
    expect(report.findings[0].threat_intel?.known_exploited).toBe(true);
    expectContract(scanReportSchema, report);
    expectContract(scanReportSchema, pendingScanReport({ ...scan, status: "queued" }));
  });
});

describe("undocumentedFields", () => {
  it("finds a field the contract doesn't name, however deep", () => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const report = { ...pendingScanReport(scan0), extra: 1, fixed_findings: [{ check_id: null, severity: "low", title: "t", secret: 1 }] } as any;
    expect(undocumentedFields(scanReportSchema, report)).toEqual(["extra", "fixed_findings[0].secret"]);
  });
});
const scan0 = { id: "s1", owner: "o1", target_url: "https://a.example", status: "queued", created_at: "2026-12-24T00:00:00.000Z" };

describe("the promise to give notice", () => {
  const months = (from: string, n: number) => {
    const d = new Date(`${from}T00:00:00Z`);
    d.setUTCMonth(d.getUTCMonth() + n);
    return d.toISOString().slice(0, 10);
  };

  it("is kept by every route that is going", () => {
    for (const { id, retiring } of OPERATIONS) if (retiring) expect(retiring.stops >= months(retiring.announced, NOTICE_MONTHS), id).toBe(true);
  });

  it("is in the file, and a route that is going says when and what to use", () => {
    expect(JSON.stringify(doc)).toContain(`at least ${NOTICE_MONTHS} months' notice`);
    const [first, ...rest] = OPERATIONS;
    OPERATIONS[0] = { ...first, retiring: { announced: "2027-01-01", stops: "2027-07-01", instead: "Use listFindings." } };
    try {
      const op = (buildOpenApi("https://x.test") as { paths: Record<string, Record<string, Record<string, unknown>>> }).paths[first.path][first.method];
      expect(op).toMatchObject({ deprecated: true, description: expect.stringContaining("Stops working on 2027-07-01. Use listFindings.") });
    } finally {
      OPERATIONS[0] = first;
    }
    expect(rest.some((o) => o.retiring)).toBe(false);
  });
});
