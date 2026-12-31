// One customer can never reach another's Threat Watch data (docs/THREAT-WATCH.md
// §6.2). Two unconnected accounts, both on every plan: Mallory calls each
// /api/threats route with their own login and Alice's ids, and with
// ?account=<Alice>. Nothing of Alice's may come back or change.
//
// The list below must name every route file, so a new route fails this test
// until it has a case. /api/v1/threats is covered with real keys in
// ../v1/threats.test.ts.
import { readdirSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import type { MemoryDb } from "@/lib/threatWatch/testDb";

const { authMock, holder } = vi.hoisted(() => ({ authMock: vi.fn(), holder: { db: null as unknown } }));
vi.mock("@/lib/apiAuth", () => {
  const client = () => (holder.db as MemoryDb).client;
  return { authenticateApiRequest: authMock, supabaseAdmin: { from: (t: string) => client().from(t), rpc: (f: string, a: Record<string, unknown>) => client().rpc(f, a) } };
});
vi.mock("@/lib/planAccess", async (orig) => ({ ...(await orig<typeof import("@/lib/planAccess")>()), planGate: async () => "ok" }));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: async () => ({ allowed: true, retryAfterSeconds: 0 }) }));
vi.mock("@sentry/nextjs", () => ({ captureMessage: vi.fn(), captureException: vi.fn() }));

import { buildSnapshot, threatDraftSchema } from "@/lib/threatWatch/catalogue";
import { STARTER_THREATS } from "@/lib/threatWatch/starters";
import { memoryDb } from "@/lib/threatWatch/testDb";

const id = (n: number) => `0000000${n}-0000-4000-8000-000000000000`;
const ALICE = id(1), MALLORY = id(2), THREAT = id(3), EXPOSURE = id(4), ASSET = id(5), TAG = id(6), VIEW = id(7), SCHEDULE = id(8), ALL_CLIENTS = id(9), PARTS = "00000010-0000-4000-8000-000000000000";
const STATEMENT = "99999999-9999-4999-8999-999999999999";
/** In every row of Alice's that a response could show. */
const SECRET = "alice-only";
const SLUG = "nemesiis";

type Case = { route: string; method: RequestMethod; query?: Record<string, string>; body?: unknown; /** With Alice's id. Lists have none: they show Mallory's own. */ foreign?: 400 | 404 };
const exposure = { id: EXPOSURE };
const CASES: Case[] = [
  { route: "index", method: "GET" },
  { route: "[slug]/index", method: "GET", query: { slug: SLUG } },
  { route: "[slug]/exposures", method: "GET", query: { slug: SLUG } },
  { route: "[slug]/timeline", method: "GET", query: { slug: SLUG } },
  { route: "alert-routes", method: "GET" },
  { route: "alert-routes", method: "PUT", body: { extra_recipients: [ALICE] }, foreign: 400 },
  { route: "assets/[id]", method: "PATCH", query: { id: ASSET }, body: { criticality: "low" }, foreign: 404 },
  { route: "ce-evidence", method: "GET" },
  { route: "coverage", method: "GET" },
  { route: "exposures/[id]/index", method: "GET", query: exposure, foreign: 404 },
  { route: "exposures/[id]/index", method: "PATCH", query: exposure, body: { status: "in_progress" }, foreign: 404 },
  { route: "exposures/[id]/checklist", method: "PUT", query: exposure, body: { position: 0, done: true }, foreign: 404 },
  { route: "exposures/[id]/mitigations", method: "POST", query: exposure, body: { description: "Blocked at the firewall" }, foreign: 404 },
  { route: "exposures/[id]/notes", method: "POST", query: exposure, body: { body: "Checked with the host" }, foreign: 404 },
  { route: "exposures/[id]/recheck", method: "POST", query: exposure, foreign: 404 },
  { route: "exposures/[id]/risk", method: "POST", query: exposure, body: { action: "approve" }, foreign: 404 },
  { route: "exposures/[id]/ticket", method: "POST", query: exposure, foreign: 404 },
  { route: "exposures/bulk", method: "POST", body: { action: "assign", ids: [EXPOSURE], assignee: null } },
  { route: "exposures/index", method: "GET" },
  { route: "exposures/options", method: "GET" },
  { route: "listed", method: "GET" },
  { route: "portfolio/index", method: "GET" },
  { route: "portfolio/metrics", method: "GET" },
  { route: "portfolio/schedules", method: "GET" },
  { route: "portfolio/schedules", method: "PATCH", body: { id: ALL_CLIENTS, enabled: false }, foreign: 404 },
  { route: "portfolio/schedules", method: "DELETE", body: { id: ALL_CLIENTS }, foreign: 404 },
  { route: "report/index", method: "GET", query: { format: "json" } },
  { route: "report/index", method: "GET", query: { format: "json", view: VIEW }, foreign: 404 },
  { route: "report/schedules", method: "GET" },
  { route: "report/schedules", method: "POST", body: { view_id: VIEW, sections: ["headline"], format: "csv", frequency: "weekly", recipients: [MALLORY] }, foreign: 400 },
  { route: "report/schedules", method: "PATCH", body: { id: SCHEDULE, enabled: false }, foreign: 404 },
  { route: "report/schedules", method: "DELETE", body: { id: SCHEDULE }, foreign: 404 },
  { route: "software/[id]/index", method: "POST", query: { id: PARTS }, foreign: 404 },
  { route: "software/[id]/index", method: "DELETE", query: { id: PARTS }, foreign: 404 },
  { route: "software/[id]/flaws", method: "PUT", query: { id: PARTS }, body: { e: "npm", n: SECRET, v: "1.0.0", flaw: "F", justification: "component_not_present", detail: "Not mine to say", reviewOn: new Date(Date.now() + 30 * 86_400_000).toISOString().slice(0, 10) }, foreign: 404 },
  { route: "software/[id]/flaws", method: "DELETE", query: { id: PARTS }, body: { statementId: STATEMENT }, foreign: 404 },
  { route: "software/index", method: "GET" },
  { route: "tags/[id]", method: "DELETE", query: { id: TAG }, foreign: 404 },
  { route: "tags/index", method: "POST", body: { name: "Mine" } },
  { route: "alert-history", method: "GET" },
  { route: "trends", method: "GET" },
  { route: "views/[id]", method: "PATCH", query: { id: VIEW }, body: { name: "Taken" }, foreign: 404 },
  { route: "views/[id]", method: "DELETE", query: { id: VIEW }, foreign: 404 },
  { route: "views/index", method: "GET" },
];
/** Always the caller's own account, whatever ?account= says. */
const OWN_ACCOUNT_ONLY = new Set(["alert-history", "alert-routes", "ce-evidence", "portfolio/index", "portfolio/metrics", "portfolio/schedules", "software/[id]/index", "software/[id]/flaws", "software/index"]);

const modules = import.meta.glob<{ default: (req: NextApiRequest, res: NextApiResponse) => unknown }>("../../../pages/api/threats/**/*.ts");
let db: MemoryDb;
/** Everything of Alice's, to show it is untouched. */
const alices = () => JSON.stringify(Object.entries(db.tables).map(([t, rows]) => [t, rows.filter((r) => r.owner === ALICE)] as const).filter(([, rows]) => rows.length > 0));

async function asMallory(c: Case, account?: string) {
  const load = modules[`../../../pages/api/threats/${c.route}.ts`];
  const { default: handler } = await load();
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method: c.method, query: { ...c.query, ...(account ? { account } : {}) }, body: (c.body ?? {}) as never });
  await handler(req, res);
  // When it was made says nothing about whose it is.
  return { status: res._getStatusCode(), body: String(res._getData() ?? "").replace(/"generatedAt":"[^"]*"/, "") };
}

beforeEach(() => {
  vi.stubEnv("THREAT_WATCH_ENABLED", "true");
  vi.spyOn(console, "error").mockImplementation(() => {});
  authMock.mockReset().mockResolvedValue({ ownerId: MALLORY, via: "session" });
  const now = new Date().toISOString();
  const snapshot = buildSnapshot(threatDraftSchema.parse(STARTER_THREATS.find((t) => t.draft.slug === SLUG)!.draft), { version: 1, publishedAt: now });
  db = memoryDb({
    users: [{ id: ALICE, email: `${SECRET}@example.test` }, { id: MALLORY, email: "mallory@example.test" }],
    teams: [{ id: "team-a", owner_id: ALICE }, { id: "team-m", owner_id: MALLORY }],
    team_members: [],
    threats: [{ id: THREAT, slug: SLUG, name: "Nemesiis", status: "published", published_at: now, current_version: 1 }],
    threat_versions: [{ threat_id: THREAT, version: 1, snapshot, published_at: now }],
    threat_assets: [{ id: ASSET, owner: ALICE, kind: "web_host", asset_key: `${SECRET}.example`, label: `${SECRET}.example`, last_seen_at: now, facts: { web: [{ tech: "WordPress", version: "6.4", packagedBy: null }] } }],
    exploited_vulnerabilities: [{ id: "kev", cve_id: "CVE-2026-1001", vendor: "WordPress", product: "WordPress", name: null, description: null, date_added: now.slice(0, 10), ransomware: false, vendor_links: [], cwes: [], epss: null }],
    assets: [{ id: ASSET, owner: ALICE, kind: "web_host", asset_key: `${SECRET}.example`, label: `${SECRET}.example` }],
    threat_exposures: [{ id: EXPOSURE, owner: ALICE, threat_id: THREAT, asset_id: ASSET, verdict: "exposed", confidence: "high", reason: "version_in_range", evidence: { source: SECRET }, status: "open", assignee: null, patched_at: null, first_seen_at: now, last_checked_at: now, last_changed_at: now }],
    threat_exposure_events: [{ id: 1, exposure_id: EXPOSURE, owner: ALICE, at: now, kind: "opened", to_value: SECRET }],
    threat_owner_summaries: [{ owner: ALICE, threat_id: THREAT, exposed: 7777, possibly: 0, not_seen: 0, error: 0, fixed: 0, check_failed: 0, updated_at: now }],
    audit_logs: [{ owner: ALICE, action: "threat_alert.sent", created_at: now, metadata: { threat: SECRET, route: "exposed", exposure_ids: [EXPOSURE], channels: ["email"] } }],
    threat_alerts: [{ owner: ALICE, threat_id: THREAT, asset_id: ASSET, exposure_id: EXPOSURE, verdict_rank: 2, route: "exposed", created_at: now }],
    account_tags: [{ id: TAG, owner: ALICE, name: SECRET }],
    saved_views: [{ id: VIEW, owner: ALICE, created_by: ALICE, scope: "threat_exposures", name: SECRET, shared: true, is_default: false, filters: {}, sort: "priority", group_by: null, columns: ["threat"], updated_at: now }],
    scheduled_reports: [
      { id: SCHEDULE, owner: ALICE, kind: "threat_watch", created_by: ALICE, params: { view_id: VIEW, sections: ["headline"], note: SECRET }, format: "csv", frequency: "weekly", recipients: [ALICE], enabled: true },
      { id: ALL_CLIENTS, owner: ALICE, kind: "threat_portfolio", created_by: ALICE, params: { note: SECRET }, format: "csv", frequency: "weekly", recipients: [ALICE], enabled: true },
    ],
    software_lists: [{ id: PARTS, owner: ALICE, name: SECRET, format: "cyclonedx", components: [{ e: "npm", n: SECRET, v: "1.0.0" }], total_parts: 1, skipped: {}, result: null, checked_at: null, check_failed_at: null, updated_at: now }],
    software_flaw_statements: [{ id: STATEMENT, owner: ALICE, list_id: PARTS, ecosystem: "npm", part: SECRET, version: "1.0.0", flaw_id: "F", justification: "component_not_present", detail: SECRET, review_on: "2099-01-01", exploited_when_set: false, updated_at: now }],
    threat_alert_routes: [{ owner: ALICE, channels: {}, extra_recipients: [ALICE], escalate_first_hours: 5, escalate_second_hours: 9 }],
  });
  // The page's SQL runs only in Postgres (tests/db/threatViews.db.test.ts): show whose rows it was asked for.
  for (const fn of ["threat_exposure_page", "threat_exposure_groups"]) {
    db.functions[fn] = (a) => {
      if (a.p_owner !== MALLORY) throw new Error(`${fn} was asked for ${SECRET}`);
      return [];
    };
  }
  holder.db = db;
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

const name = (c: Case) => `${c.method} ${c.route}${c.foreign && c.query?.view ? " (view)" : ""}`;

// Each route is loaded inside its first case, which can pass 5 seconds on a busy machine.
vi.setConfig({ testTimeout: 20_000 });

describe("another customer's Threat Watch data", () => {
  it("has a case for every route", () => {
    const dir = join(process.cwd(), "src", "pages", "api", "threats");
    const files = (d: string): string[] => readdirSync(d).flatMap((n) => (statSync(join(d, n)).isDirectory() ? files(join(d, n)) : [relative(dir, join(d, n)).split(sep).join("/").replace(/\.ts$/, "")]));
    expect([...new Set(CASES.map((c) => c.route))].sort()).toEqual(files(dir).sort());
  });

  it.each(CASES.map((c) => [name(c), c] as const))("%s: with their ids, from your own account", async (_n, c) => {
    const before = alices();
    const r = await asMallory(c);
    if (c.foreign) expect(r.status).toBe(c.foreign);
    else expect(r.status).toBeLessThan(300);
    expect(r.body).not.toContain(SECRET);
    expect(r.body).not.toContain("7777");
    expect(alices()).toBe(before);
  });

  it("leaves another account's alerts out of the alert history", async () => {
    const mine = await asMallory({ route: "alert-history", method: "GET" });
    expect(JSON.parse(mine.body).entries).toEqual([]);
  });

  it.each(CASES.filter((c) => !OWN_ACCOUNT_ONLY.has(c.route)).map((c) => [name(c), c] as const))("%s: asking for their account is a 404", async (_n, c) => {
    const before = alices();
    const r = await asMallory(c, ALICE);
    expect(r.status).toBe(404);
    expect(r.body).not.toContain(SECRET);
    expect(alices()).toBe(before);
  });

  it.each(CASES.filter((c) => OWN_ACCOUNT_ONLY.has(c.route) && c.method === "GET").map((c) => [name(c), c] as const))("%s: ?account= is ignored, so it shows your own", async (_n, c) => {
    const [own, asked] = [await asMallory(c), await asMallory(c, ALICE)];
    expect(asked).toEqual(own);
  });

  it("bulk reports their exposure as one it couldn't find", async () => {
    const r = await asMallory(CASES.find((c) => c.route === "exposures/bulk")!);
    expect(JSON.parse(r.body)).toMatchObject({ changed: 0, failed: 1 });
  });
});
