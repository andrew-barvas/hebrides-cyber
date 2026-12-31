// GA-02: the packaged GitHub Action (action/index.js) run against the real
// /api/v1 routes. Customers' builds run whatever is on `master`, so a field
// renamed in a route has to fail here, not in their pipelines. Only the
// database, the caller's key and the outside world are stand-ins: every
// request the Action sends and every answer it reads is the real one.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import path from "node:path";
import { createMocks } from "node-mocks-http";
import type { NextApiHandler, NextApiRequest, NextApiResponse } from "next";
import { fakeSupabase, type FakeCall, type FakeResult } from "@/lib/phishing/testFixtures";

const db = vi.hoisted(() => ({ from: null as unknown as (table: string) => unknown }));
const key = vi.hoisted(() => ({ scopes: [] as readonly string[] }));
vi.mock("@/lib/apiAuth", () => ({
  requireApiScope: vi.fn(async (req: NextApiRequest, res: NextApiResponse, scope: string) => {
    if (req.headers.authorization === "Bearer hc_test_key" && !key.scopes.includes(scope)) {
      res.status(403).json({ error: `This key needs ${scope}`, code: "insufficient_scope" });
      return null;
    }
    if (req.headers.authorization === "Bearer hc_test_key") return { ownerId: "owner-1", via: "key" };
    res.status(401).json({ error: "Use: Authorization: Bearer <api-key>" });
    return null;
  }),
  supabaseAdmin: { from: (table: string) => db.from(table) },
}));
vi.mock("@/lib/ownership", async (orig) => ({ ...(await orig<typeof import("@/lib/ownership")>()), validateNoSsrf: vi.fn(async () => {}), isDomainVerified: vi.fn(async () => true) }));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: vi.fn(async () => ({ allowed: true })) }));
vi.mock("@/lib/freeTier", () => ({ isFreeTierExhausted: vi.fn(async () => false), FREE_TIER_EXHAUSTED_MESSAGE: "used" }));
vi.mock("@/lib/onDemandScanTrigger", () => ({ triggerOnDemandWorkflow: vi.fn(async () => {}) }));
vi.mock("@/lib/planAccess", async (orig) => ({ ...(await orig<typeof import("@/lib/planAccess")>()), hasProAccess: vi.fn(async () => true) }));
const kev = vi.hoisted(() => ({ list: null as Map<string, { ransomware: boolean }> | null }));
vi.mock("@/lib/scanners/threatIntel", async (orig) => ({ ...(await orig<typeof import("@/lib/scanners/threatIntel")>()), loadKev: vi.fn(async () => kev.list) }));
vi.mock("@/lib/attackSurfaceMonitor", async (orig) => ({ ...(await orig<typeof import("@/lib/attackSurfaceMonitor")>()), deliverNotice: vi.fn(async () => ({ delivered: true, errors: [] })) }));

import scansRoute from "@/pages/api/v1/scans";
import scanRoute from "@/pages/api/v1/scans/[id]";
import exportRoute from "@/pages/api/v1/scans/[id]/export";
import dependencyRoute from "@/pages/api/v1/dependency-diff";
import softwareListsRoute from "@/pages/api/v1/software-lists";
import { BUILD_KEYS } from "@/lib/apiScopes";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";

const require = createRequire(import.meta.url);
const action = require(path.resolve(process.cwd(), "..", "action", "index.js")) as { main: () => Promise<void> };

const API = "https://www.hebridescyber.co.uk";
const SCAN_ID = "b3f1c2d4-0000-4000-8000-000000000001";
const TARGET = "https://shop.example.com";
const finding = (checkId: string, severity: string) => ({ checkId, severity, title: `Title of ${checkId}`, detail: "d" });

let dir: string;
let log: string[];
let tables: { status: string; findings: unknown[] | null; previous: unknown[] | null; triage: unknown[] };
/** Answers given before the scan route is asked, one per status check. */
let interruptions: Array<() => Response | Promise<Response>>;
let statusChecks: number;
/** Given instead of the parts list route's own answer. */
let partsListAnswer: (() => Response | Promise<Response>) | null;
let osvDown: boolean;
/** The same for starting a scan. */
let startProblems: Array<() => Response | Promise<Response>>;
let starts: number;
/** Stands in for GitHub's comments on pull request 7. */
let comments: Array<{ id: number; body: string }>;
let githubDown: boolean;
const github = (url: URL, init: RequestInit): Response => {
  if (githubDown) return Response.json({}, { status: 403 });
  const body = init.body ? (JSON.parse(init.body as string) as { body: string }).body : "";
  if (init.method === "POST" && url.pathname === "/repos/a/b/issues/7/comments") comments.push({ id: comments.length + 1, body });
  else if (init.method === "PATCH") comments.find((c) => c.id === Number(url.pathname.split("/").pop()))!.body = body;
  return Response.json(comments);
};
const savedEnv = { ...process.env };

const answer = (c: FakeCall): FakeResult => {
  if (c.table === "scans") {
    if (c.op === "insert") return { data: { id: SCAN_ID } };
    if (c.filters.some((f) => f[0] === "neq")) return { data: tables.previous ? [{ id: "earlier", target_url: TARGET, scan_results: [{ results: { findings: tables.previous } }] }] : [] };
    // Only the scan it was given: an Action that lost the id must not be handed a report.
    const id = c.filters.find((f) => f[0] === "eq" && f[1] === "id");
    if (id) return id[2] !== SCAN_ID ? { data: null } : { data: { id: SCAN_ID, owner: "owner-1", target_url: TARGET, status: tables.status, created_at: "2026-12-20T10:00:00Z" } };
    return { data: null };
  }
  if (c.table === "scan_results") return { data: tables.findings ? { score: 81, summary: "s", created_at: "2026-12-20T10:02:00Z", results: { findings: tables.findings } } : null };
  if (c.table === "finding_triage") return { data: tables.triage };
  return { data: [] };
};

async function callRoute(route: NextApiHandler, url: URL, init: RequestInit, query: Record<string, string> = {}): Promise<Response> {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({
    method: (init.method ?? "GET") as "GET",
    query: { ...Object.fromEntries(url.searchParams), ...query },
    headers: Object.fromEntries(new Headers(init.headers).entries()),
    body: init.body ? JSON.parse(init.body as string) : undefined,
  });
  await route(req, res);
  return new Response(res._getData(), { status: res.statusCode, headers: { "content-type": "application/json" } });
}

const OSV = {
  id: "GHSA-aaaa-bbbb-cccc",
  aliases: ["CVE-2021-1234"],
  summary: "Prototype pollution",
  database_specific: { severity: "HIGH" },
  affected: [{ package: { ecosystem: "npm", name: "lodash" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.21" }] }] }],
};

const fakeFetch = async (input: string | URL | Request, init: RequestInit = {}): Promise<Response> => {
  const url = new URL(String(input));
  if (url.origin === API) {
    if (url.pathname === "/api/v1/scans") {
      starts++;
      const interrupted = startProblems.shift();
      return interrupted ? interrupted() : callRoute(scansRoute, url, init);
    }
    const exported = /^\/api\/v1\/scans\/([^/]+)\/export$/.exec(url.pathname)?.[1];
    if (exported) return callRoute(exportRoute, url, init, { id: exported });
    if (url.pathname === "/api/v1/dependency-diff") return callRoute(dependencyRoute, url, init);
    if (url.pathname === "/api/v1/software-lists") return partsListAnswer ? partsListAnswer() : callRoute(softwareListsRoute, url, init);
    const id = /^\/api\/v1\/scans\/([^/]+)$/.exec(url.pathname)?.[1];
    if (id) {
      statusChecks++;
      const interrupted = interruptions.shift();
      return interrupted ? interrupted() : callRoute(scanRoute, url, init, { id });
    }
  }
  if (url.hostname === "api.github.com") return github(url, init);
  if (url.hostname === "api.osv.dev") {
    if (osvDown) return new Response("down", { status: 503 });
    if (url.pathname.endsWith("/querybatch")) {
      const { queries } = JSON.parse(init.body as string) as { queries: Array<{ package?: { name?: string; purl?: string } }> };
      return Response.json({ results: queries.map((q) => (JSON.stringify(q).includes("lodash") ? { vulns: [{ id: OSV.id }] } : {})) });
    }
    return Response.json(OSV);
  }
  throw new Error(`Unexpected request to ${url}`);
};

async function run(inputs: Record<string, string>, scopes?: readonly string[]) {
  key.scopes = scopes ?? BUILD_KEYS[(inputs.mode ?? "scan") as keyof typeof BUILD_KEYS].scopes;
  for (const [k, v] of Object.entries({ "api-key": "hc_test_key", "target-url": TARGET, ...inputs })) process.env[`INPUT_${k.toUpperCase()}`] = v;
  const done = action.main().then(() => null, (err: Error) => err);
  await vi.runAllTimersAsync();
  const err = await done;
  // fail() throws to stop the run, having set an exit code; anything else is a crash.
  if (err && process.exitCode === undefined) throw err;
  const code = process.exitCode ?? 0;
  const failed = code !== 0;
  process.exitCode = undefined;
  const outputs = Object.fromEntries(readFileSync(path.join(dir, "output"), "utf8").split("\n").filter(Boolean).map((l) => [l.slice(0, l.indexOf("=")), l.slice(l.indexOf("=") + 1)]));
  return { failed, code, outputs, out: log.join("\n") };
}

beforeEach(() => {
  dir = mkdtempSync(path.join(tmpdir(), "hebrides-action-"));
  for (const f of ["output", "summary"]) writeFileSync(path.join(dir, f), "");
  process.env.GITHUB_OUTPUT = path.join(dir, "output");
  process.env.GITHUB_STEP_SUMMARY = path.join(dir, "summary");
  delete process.env.GITHUB_REPOSITORY;
  tables = { status: "completed", findings: [], previous: [], triage: [] };
  interruptions = [];
  statusChecks = 0;
  partsListAnswer = null;
  osvDown = false;
  kev.list = new Map();
  startProblems = [];
  starts = 0;
  comments = [];
  githubDown = false;
  log = [];
  db.from = fakeSupabase(answer).client.from as unknown as typeof db.from;
  vi.spyOn(console, "log").mockImplementation((line: string) => void log.push(line));
  vi.stubGlobal("fetch", fakeFetch);
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"], now: new Date("2026-12-20T10:05:00Z") });
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  process.env = { ...savedEnv };
  process.exitCode = undefined;
  rmSync(dir, { recursive: true, force: true });
});

describe("the GitHub Action against the real scan routes", () => {
  it("fails the build on a new high finding, and reports the score, count and link", async () => {
    tables = { ...tables, findings: [finding("tls.weak", "high"), finding("dns.spf", "low")], previous: [finding("dns.spf", "low")] };
    const { failed, outputs, out } = await run({});
    expect(out).toContain("NEW [high] Title of tls.weak");
    expect(out).toContain('1 new finding(s) at or above "high"');
    expect(outputs).toEqual({ result: "findings", score: "81", "compared-to-previous-scan": "true", "new-finding-count": "1", "report-url": `${API}/dashboard/scans/${SCAN_ID}` });
    expect(failed).toBe(true);
  });

  it("passes when the new finding has been accepted, and says so", async () => {
    tables = {
      ...tables,
      findings: [finding("tls.weak", "high")],
      triage: [{ id: "t1", owner: "owner-1", target_host: "shop.example.com", check_id: "tls.weak", state: "accepted_risk", reason: "documented", expires_at: null, created_at: "2026-12-01T00:00:00Z", updated_at: "2026-12-01T00:00:00Z" }],
    };
    const { failed, out } = await run({});
    expect(out).toContain("triaged (accepted_risk), not counted");
    expect(failed).toBe(false);
  });

  it("passes the first scan of a site, which has nothing to compare with", async () => {
    tables = { ...tables, findings: [finding("tls.weak", "critical")], previous: null };
    const { failed, outputs, out } = await run({});
    expect(out).toContain("First scan of this target");
    expect(outputs["compared-to-previous-scan"]).toBe("false");
    expect(failed).toBe(false);
  });

  it("waits while the scan is queued or running, and fails when it failed", async () => {
    tables = { ...tables, status: "queued", findings: null };
    interruptions = [() => callRoute(scanRoute, new URL(API), { headers: { Authorization: "Bearer hc_test_key" } }, { id: SCAN_ID }).then((r) => ((tables.status = "failed"), r))];
    const { failed, out } = await run({});
    expect(statusChecks).toBe(2);
    expect(out).toContain("Scan failed while running");
    expect(failed).toBe(true);
  });

  it("shows our reason when the scan can't be queued", async () => {
    const { failed, out } = await run({ "api-key": "wrong" });
    expect(out).toContain("HTTP 401): Use: Authorization: Bearer <api-key>");
    expect(failed).toBe(true);
  });
});

describe("telling a problem with the check from a problem found", () => {
  const down = () => new Response("<html>Bad gateway</html>", { status: 502 });
  const NEW = () => (tables = { ...tables, findings: [finding("tls.weak", "high")] });

  it("ends with 1 and says so for a new finding", async () => {
    NEW();
    const { code, outputs, out } = await run({});
    expect([code, outputs.result]).toEqual([1, "findings"]);
    expect(out).toContain("::error title=Hebrides Cyber: new findings::");
  });

  it("ends with 2 for an outage of ours, which never reads as a finding", async () => {
    startProblems = [down, down, down];
    const { code, outputs, out } = await run({});
    expect([starts, code]).toEqual([3, 2]);
    expect(outputs).toEqual({ result: "error" });
    expect(out).toContain("::error title=Hebrides Cyber: could not check::Could not start the scan (HTTP 502)");
    expect(out).toContain("no response body. This is a problem with the check, not something found in your site or code.");
    expect(out).not.toContain("new finding");
  });

  it("starts the scan after a brief problem", async () => {
    startProblems = [down, () => Promise.reject(new TypeError("fetch failed"))];
    const { code, outputs } = await run({});
    expect([starts, code, outputs.result]).toEqual([3, 0, "passed"]);
  });

  it("doesn't start a second scan after a timeout, which would compare with the first and pass", async () => {
    startProblems = [() => Promise.reject(new DOMException("aborted", "AbortError"))];
    const { code, out } = await run({});
    expect([starts, code]).toEqual([1, 2]);
    expect(out).toContain("no answer in time");
  });

  it("lets the build go on after an outage when asked, and only then", async () => {
    startProblems = [down, down, down];
    const outage = await run({ "on-error": "warn" });
    expect([outage.code, outage.outputs.result]).toEqual([0, "error"]);
    expect(outage.out).toContain("::warning title=Hebrides Cyber: could not check::");
    writeFileSync(path.join(dir, "output"), "");
    NEW();
    expect((await run({ "on-error": "warn" })).code).toBe(1);
    expect((await run({ "on-error": "warn", "api-key": "wrong" })).code).toBe(2);
  });

  it("doesn't retry a wrong key, and refuses an on-error it doesn't know", async () => {
    const wrong = await run({ "api-key": "wrong" });
    expect([starts, wrong.code]).toEqual([1, 2]);
    expect(wrong.out).toContain("::error title=Hebrides Cyber: check the settings::");
    expect((await run({ "on-error": "ignore" })).out).toContain('on-error must be "fail" or "warn"');
  });

  it("keeps a title from the scanned site on one line of the log", async () => {
    tables = { ...tables, findings: [{ ...finding("x", "low"), title: "100%\n::error::made up" }] };
    const { out } = await run({});
    expect(out).toContain("::warning::NEW [low] 100%25%0A::error::made up");
  });
});

describe("where the results go", () => {
  const onPullRequest = () => {
    writeFileSync(path.join(dir, "event.json"), JSON.stringify({ pull_request: { number: 7 } }));
    process.env.GITHUB_EVENT_PATH = path.join(dir, "event.json");
    process.env.GITHUB_REPOSITORY = "a/b";
  };
  beforeEach(() => {
    delete process.env.GITHUB_EVENT_PATH;
    delete process.env.GITHUB_API_URL;
  });

  it("keeps one comment per site on the pull request, with only what's new", async () => {
    onPullRequest();
    tables = { ...tables, findings: [finding("tls.weak", "high"), finding("dns.spf", "low")], previous: [finding("dns.spf", "low")] };
    await run({ "github-token": "gh" });
    expect(comments).toHaveLength(1);
    expect(comments[0].body).toContain("| high ⛔ | Title of tls.weak |");
    expect(comments[0].body).not.toContain("dns.spf");
    tables = { ...tables, findings: [], previous: [] };
    await run({ "github-token": "gh" });
    expect(comments).toHaveLength(1);
    expect(comments[0].body).toContain("Nothing new since the previous scan.");
  });

  it("passes or fails on the scan, not on whether it could comment", async () => {
    onPullRequest();
    githubDown = true;
    const { code, out } = await run({ "github-token": "gh" });
    expect(code).toBe(0);
    expect(out).toContain("Couldn't post the pull-request comment");
  });

  it("comments only when given a token and a pull request, and always writes the job summary", async () => {
    await run({ "github-token": "gh" });
    onPullRequest();
    await run({ "github-token": "" });
    expect(comments).toEqual([]);
    expect(readFileSync(path.join(dir, "summary"), "utf8")).toContain("Score **81/100**");
  });

  it("writes every finding as SARIF, and only warns when it can't", async () => {
    tables = { ...tables, findings: [finding("tls.weak", "low")] };
    const file = path.join(dir, "out.sarif");
    expect((await run({ "sarif-file": file })).code).toBe(0);
    expect(JSON.parse(readFileSync(file, "utf8"))).toMatchObject({ version: "2.1.0" });
    const { code, out } = await run({ "sarif-file": path.join(dir, "missing", "out.sarif") });
    expect(code).toBe(0);
    expect(out).toContain("Couldn't write the SARIF report");
  });
});

// Every other test here runs with only the scopes we tell customers to give each
// mode (see run), so a route that starts asking for more fails there.
describe("the permissions we say each mode needs", () => {
  it("are what the guide says", () => {
    const guide = readFileSync(path.resolve(process.cwd(), "..", "action", "README.md"), "utf8");
    for (const [mode, { label, scopes }] of Object.entries(BUILD_KEYS)) expect(guide).toContain(`| \`${mode}\` | ${label} | ${scopes.map((s) => `\`${s}\``).join(", ")} |`);
  });

  it("are all needed: a scan with one fewer is a settings problem", async () => {
    for (const left of BUILD_KEYS.scan.scopes) {
      const { code, out } = await run({}, [left]);
      expect(code).toBe(2);
      expect(out).toContain("check the settings");
    }
  });
});

describe("the Node version it asks for", () => {
  it("is one GitHub's runners still have", () => {
    expect(readFileSync(path.resolve(process.cwd(), "..", "action", "action.yml"), "utf8")).toMatch(/using: "node24"/);
  });
});

describe("a status check that goes wrong", () => {
  const lost = () => Promise.reject(new TypeError("fetch failed"));
  const proxyError = () => new Response("<html>Bad gateway</html>", { status: 502 });
  const busy = () => Response.json({ error: "Rate limit exceeded" }, { status: 429 });
  const page = () => new Response("<html>Starting</html>", { status: 200 });

  it("is tried again: one lost answer doesn't fail a build whose scan is fine", async () => {
    interruptions = [lost, proxyError, busy, page];
    const { failed, outputs } = await run({});
    expect(statusChecks).toBe(5);
    expect(outputs.score).toBe("81");
    expect(failed).toBe(false);
  });

  it("fails after a minute of nothing else, never passes", async () => {
    interruptions = Array.from({ length: 500 }, () => proxyError);
    const { failed, outputs, out } = await run({});
    expect(statusChecks).toBe(12);
    expect(out).toContain("Could not check scan status (HTTP 502)");
    expect(outputs).toEqual({ result: "error" });
    expect(failed).toBe(true);
  });

  it("starts the count again after a good answer", async () => {
    tables = { ...tables, status: "running", findings: null };
    const running = () => callRoute(scanRoute, new URL(API), { headers: { Authorization: "Bearer hc_test_key" } }, { id: SCAN_ID });
    interruptions = [...Array.from({ length: 11 }, () => lost), running, ...Array.from({ length: 10 }, () => lost), () => running().then((r) => ((tables = { ...tables, status: "completed", findings: [] }), r))];
    const { failed } = await run({});
    expect(statusChecks).toBe(24);
    expect(failed).toBe(false);
  });

  it("isn't tried again when the answer won't change, such as a scan that isn't there", async () => {
    interruptions = [() => Response.json({ error: "Scan not found" }, { status: 404 })];
    const { failed, out } = await run({});
    expect(statusChecks).toBe(1);
    expect(out).toContain("(HTTP 404): Scan not found");
    expect(failed).toBe(true);
  });
});

describe("the GitHub Action's dependency check against the real route", () => {
  const lock = (pkgs: Record<string, string>) =>
    JSON.stringify({ lockfileVersion: 3, packages: { "": { dependencies: Object.fromEntries(Object.keys(pkgs).map((n) => [n, "*"])) }, ...Object.fromEntries(Object.entries(pkgs).map(([n, version]) => [`node_modules/${n}`, { version }])) } });
  const git = (...args: string[]) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", ...args], { cwd: dir, encoding: "utf8", env: { ...process.env, GIT_DIR: path.join(dir, ".git"), GIT_WORK_TREE: dir } }).trim();

  it("fails on the vulnerable package a pull request adds, and names the package, CVE and fix", async () => {
    git("init", "-q");
    const commit = (pkgs: Record<string, string>) => {
      writeFileSync(path.join(dir, "package-lock.json"), lock(pkgs));
      git("add", "package-lock.json");
      git("commit", "-qm", "c", "--no-verify");
      return git("rev-parse", "HEAD");
    };
    const base = commit({ a: "1.0.0" });
    const head = commit({ a: "1.0.0", lodash: "4.17.0" });
    writeFileSync(path.join(dir, "event.json"), JSON.stringify({ pull_request: { number: 7, base: { sha: base }, head: { sha: head } } }));
    process.env.GITHUB_EVENT_PATH = path.join(dir, "event.json");
    process.env.GIT_DIR = path.join(dir, ".git");

    const { failed, outputs, out } = await run({ mode: "dependencies" });
    expect(out).toContain("[high] lodash@4.17.0 — CVE-2021-1234 (fixed in 4.17.21)");
    expect(outputs["new-vulnerable-packages"]).toBe("1");
    const summary = readFileSync(path.join(dir, "summary"), "utf8");
    expect(summary).toContain("| high ⛔ | `lodash@4.17.0` | CVE-2021-1234 | `4.17.21` | direct dependency |");
    expect(failed).toBe(true);
  });
});

describe("the GitHub Action's parts list against the real route", () => {
  let memory: MemoryDb;
  let file: string;
  const part = (name: string, version = "1.0.0") => ({ type: "library", name, purl: `pkg:npm/${name}@${version}` });
  const sbom = (...components: object[]) => writeFileSync(file, `\uFEFF${JSON.stringify({ bomFormat: "CycloneDX", components })}`);
  const send = (inputs: Record<string, string> = {}) => run({ mode: "parts-list", "parts-list-file": file, "parts-list-name": "Web shop", ...inputs });

  beforeEach(() => {
    process.env.THREAT_WATCH_ENABLED = "true";
    file = path.join(dir, "sbom.json");
    sbom(part("lodash", "4.17.0"), part("left-pad"), { name: "no purl" });
    memory = memoryDb({ software_lists: [], audit_logs: [], tool_kill_switches: [], users: [{ id: "owner-1", email: "owner@example.com" }], subscriptions: [{ owner: "owner-1", plan: "pro", status: "active" }] });
    db.from = memory.client.from.bind(memory.client) as unknown as typeof db.from;
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
  });

  it("saves the list and prints what is in it, without failing the build", async () => {
    kev.list = new Map([["CVE-2021-1234", { ransomware: false }]]);
    const { failed, outputs, out } = await send();
    expect(memory.rows("software_lists")).toEqual([expect.objectContaining({ owner: "owner-1", name: "Web shop", components: [{ e: "npm", n: "lodash", v: "4.17.0" }, { e: "npm", n: "left-pad", v: "1.0.0" }] })]);
    expect(out).toContain("Web shop: 1 known flaw(s) in 2 part(s) checked.");
    expect(out).toContain("Critical 0, high 1, medium 0, low 0, severity unknown 0. Used in real attacks: 1.");
    expect(out).toContain("- lodash 4.17.0: CVE-2021-1234 (fixed in 4.17.21)");
    expect(out).toContain("::warning::1 part(s) couldn't be checked");
    expect(outputs).toEqual({ result: "passed", "known-flaws": "1", "exploited-flaws": "1", "parts-not-checked": "1", "report-url": `${API}/dashboard/threats/software` });
    expect(readFileSync(path.join(dir, "summary"), "utf8")).toContain("- lodash 4.17.0: CVE-2021-1234");
    expect(out).not.toContain("hc_test_key");
    expect(failed).toBe(false);
  });

  it("fails only at the level asked for", async () => {
    expect((await send({ "fail-on": "critical" })).failed).toBe(false);
    expect((await send({ "fail-on": "exploited" })).failed).toBe(false);
    const high = await send({ "fail-on": "high" });
    expect(high.out).toContain('::error title=Hebrides Cyber: new findings::1 known flaw(s) at or above "high" severity.');
    expect([high.code, high.outputs.result]).toEqual([1, "findings"]);
    kev.list = new Map([["CVE-2021-1234", { ransomware: false }]]);
    expect((await send({ "fail-on": "exploited" })).failed).toBe(true);
    expect((await send({ "fail-on": "info" })).out).toContain("::error title=Hebrides Cyber: check the settings::fail-on must be one of");
  });

  it("never looks clean when the lookup is unavailable, and fails only if fail-on is set and on-error isn't warn", async () => {
    const cases: Array<() => void> = [
      () => (osvDown = true),
      () => (partsListAnswer = () => Promise.reject(new TypeError("fetch failed"))),
      () => (partsListAnswer = () => new Response("<html>Bad gateway</html>", { status: 502 })),
      () => (partsListAnswer = () => Response.json({ error: "Too many requests." }, { status: 429 })),
      () => (partsListAnswer = () => new Response("<html>Starting</html>")),
    ];
    for (const arrange of cases) {
      [osvDown, partsListAnswer] = [false, null];
      arrange();
      for (const [inputs, code, shown] of [
        [{}, 0, "::warning::"],
        [{ "fail-on": "low" }, 2, "::error title=Hebrides Cyber: could not check::"],
        [{ "fail-on": "low", "on-error": "warn" }, 0, "::warning title=Hebrides Cyber: could not check::"],
      ] as const) {
        log = [];
        writeFileSync(path.join(dir, "output"), "");
        for (const k of ["FAIL-ON", "ON-ERROR"]) delete process.env[`INPUT_${k}`];
        const got = await send(inputs);
        expect(got.out).toContain(`${shown}The parts list could not be checked, so nothing is known about its flaws.`);
        expect(got.out).not.toContain("known flaw(s) in");
        expect([got.outputs, got.code]).toEqual([{ result: "error" }, code]);
      }
    }
  });

  it("says when it isn't known what is being exploited, and doesn't pass a build that asked", async () => {
    kev.list = null;
    const quiet = await send();
    expect(quiet.out).toContain("Used in real attacks: unknown.");
    expect([quiet.outputs["exploited-flaws"], quiet.outputs.result, quiet.code]).toEqual(["", "passed", 0]);
    const asked = await send({ "fail-on": "exploited" });
    expect([asked.outputs.result, asked.code]).toEqual(["error", 2]);
  });

  it("shows our reason when a list can't be sent, and fails only if fail-on is set", async () => {
    writeFileSync(file, JSON.stringify({ hello: 1 }));
    const quiet = await send();
    expect(quiet.out).toContain("::warning::The parts list was not sent. HTTP 400: That file isn't a CycloneDX or SPDX 2 parts list.");
    expect([quiet.outputs.result, quiet.code]).toEqual(["error", 0]);
    // A mistake in the settings isn't an outage, so on-error doesn't wave it through.
    expect((await send({ "fail-on": "high", "on-error": "warn" })).code).toBe(2);
    expect((await send({ "api-key": "wrong", "fail-on": "high" })).out).toContain("HTTP 401");
    writeFileSync(file, "<bom/>");
    expect((await send()).out).toContain("isn't JSON");
    const missing = await send({ "parts-list-file": path.join(dir, "none.json"), "fail-on": "high" });
    expect(missing.out).toContain("(ENOENT)");
    expect(missing.failed).toBe(true);
    expect(memory.rows("software_lists")).toEqual([]);
  });

  it("never prints the key, or lets a name in the file start a workflow command", async () => {
    partsListAnswer = () => Promise.reject(new TypeError("Request with hc_test_key failed"));
    expect((await send()).out).toContain("Request with *** failed");
    expect(log.join("\n")).not.toContain("hc_test");
    partsListAnswer = null;
    log = [];
    sbom({ type: "library", purl: "pkg:npm/lodash%0A::error::x@4.17.0" });
    await send();
    expect(log.join("\n")).toContain("lodash ::error::x 4.17.0");
    expect(log.join("\n")).not.toMatch(/^::error::/m);
  });

  it("puts no link or formatting from a name in the job summary, even one with backslashes", async () => {
    const name = String.raw`\[a](https://x.test) <b> *c*`;
    partsListAnswer = () => Response.json({ list: { name, status: "checked", parts: { checked: 1, couldnt_check: 0 }, flaws: { total: 0, critical: 0, high: 0, medium: 0, low: 0, unknown_severity: 0, exploited: 0 }, affected: [] } });
    await send();
    expect(readFileSync(path.join(dir, "summary"), "utf8")).toContain(String.raw`\\\[a\](https://x.test) \<b\> \*c\*: 0 known flaw(s)`);
  });
});

describe("the fail-on default", () => {
  it("isn't set in action.yml, where every mode would be given the same one", () => {
    const yml = readFileSync(path.resolve(process.cwd(), "..", "action", "action.yml"), "utf8").replace(/\r/g, "");
    expect(/\n {2}fail-on:\n((?: {4}.*\n)+)/.exec(yml)![1]).not.toContain("default:");
  });
});
