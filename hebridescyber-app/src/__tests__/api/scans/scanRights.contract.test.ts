// What the scan page offers each role (scanRights.ts) against what the routes
// allow: every one is run for real as every role. A button that would be
// refused fails here, and so does one hidden from someone who could use it.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiHandler, NextApiRequest, NextApiResponse } from "next";
import { fakeDb, type FakeDb } from "@/__tests__/helpers/fakeDb";
import { SCAN_ACTIONS, scanActions, type ScanAction } from "@/lib/scanRights";

const m = vi.hoisted(() => ({ db: null as unknown as FakeDb, caller: "" }));
vi.mock("@/lib/apiAuth", () => {
  const db = new Proxy({}, { get: (_t, prop) => (m.db as unknown as Record<string | symbol, unknown>)[prop] });
  const caller = () => ({ ownerId: m.caller, via: "session" });
  return { authenticateApiRequest: async () => caller(), authenticateApiScope: async () => ({ ok: true, caller: caller() }), supabaseAdmin: db };
});
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: async () => ({ allowed: true, retryAfterSeconds: 0 }), getClientIp: () => null }));
vi.mock("@/lib/githubApp", () => ({ resolveGithubAuth: async () => ({ token: "t", source: "app" }) }));
vi.mock("@/lib/repoProof", () => ({ checkRepoProof: async () => "ok", repoProofInstructions: () => "" }));
vi.mock("@/lib/scoreBenchmark", () => ({ isBenchmarkEnabled: () => true, scanBenchmark: async () => null }));

import rights from "@/pages/api/scans/[id]/rights";
import replay from "@/pages/api/scans/[id]/replay";
import cancel from "@/pages/api/scans/[id]/cancel";
import recheck from "@/pages/api/scans/[id]/retest-finding";
import ticket from "@/pages/api/scans/[id]/create-ticket";
import benchmark from "@/pages/api/scans/[id]/benchmark";
import triage from "@/pages/api/findings/triage";
import exportScan from "@/pages/api/v1/scans/[id]/export";
import compliance from "@/pages/api/v1/scans/[id]/compliance";
import pack from "@/pages/api/v1/scans/[id]/remediation-pack";
import pdf from "@/pages/api/generate-report";
import aiFix from "@/pages/api/scans/[id]/ai-fix";
import shares from "@/pages/api/scans/[id]/shares";
import fixPr from "@/pages/api/generate-fix-pr";
import fixPlans from "@/pages/api/fix-plans/index";
import screenshots from "@/pages/api/scans/[id]/screenshots/index";

const SCAN = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const OWNER = "11111111-1111-4111-8111-111111111111";
const ROLES = ["admin", "developer", "auditor", "member"] as const;
const idFor = (role: string) => `22222222-2222-4222-8222-22222222222${["admin", "developer", "auditor", "member", "stranger"].indexOf(role)}`;
const CHECK = { checkId: "tls.expired" };

const ROUTES: Partial<Record<ScanAction, Array<{ handler: NextApiHandler; method: RequestMethod; body?: object; query?: object }>>> = {
  replay: [{ handler: replay, method: "POST" }],
  cancel: [{ handler: cancel, method: "POST" }],
  recheck: [{ handler: recheck, method: "POST", body: CHECK }],
  ticket: [{ handler: ticket, method: "POST", body: CHECK }],
  benchmark: [{ handler: benchmark, method: "GET" }],
  triage: [{ handler: triage, method: "PUT", body: { scanId: SCAN, ...CHECK, state: "false_positive", reason: "Not ours, checked by hand" } }],
  download: [
    { handler: exportScan, method: "GET", query: { format: "json" } },
    { handler: compliance, method: "GET", query: { format: "json" } },
    { handler: pack, method: "GET" },
    { handler: pdf, method: "GET", query: { scan_id: SCAN } },
  ],
  ai_fix: [{ handler: aiFix, method: "POST", body: CHECK }],
  fix_pr: [{ handler: fixPr, method: "POST", body: { scanId: SCAN, githubRepo: "me/site" } }],
  share: [{ handler: shares, method: "GET" }],
  screenshots: [{ handler: screenshots, method: "GET" }],
};
/** profile works on the caller's own site and takes no scan, so it never refuses. fix_plan has its own test below. */
const NOT_COMPARED: ScanAction[] = ["profile", "fix_plan"];

async function call(caller: string, handler: NextApiHandler, method: RequestMethod, body?: object, query: object = {}) {
  m.caller = caller;
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query: { id: SCAN, ...query }, body: body as never });
  await handler(req, res);
  return res;
}
/** Refused for who they are. A 403 for a plan or an unverified site says why; this one doesn't. */
const refused = (res: { _getStatusCode: () => number; _getData: () => string }) => res._getStatusCode() === 403 && /Forbidden|do not own|act on/i.test(res._getData());

beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => {});
  m.db = fakeDb({
    scans: [{ id: SCAN, owner: OWNER, target_url: "https://a.test/", status: "completed", created_at: "2026-12-01T00:00:00.000Z" }],
    scan_results: [{ id: "r", scan_id: SCAN, score: 50, result: {}, created_at: "2026-12-01T00:00:00.000Z" }],
    teams: [{ id: "team", owner_id: OWNER, two_step_required_from: null }],
    team_members: ROLES.map((role) => ({ team_id: "team", user_id: idFor(role), role })),
    users: [{ id: OWNER, email: "boss@x.test" }],
    ticket_integrations: [{ owner: OWNER, provider: "jira" }],
    // Everyone has a plan and a repository of their own, so only whose scan it is can refuse them.
    subscriptions: ROLES.map((role) => ({ owner: idFor(role), plan: "agency", status: "active" })),
    repo_connections: ROLES.map((role) => ({ owner: idFor(role), github_repo: "me/site" })),
  });
});

describe("what the page offers matches what the routes allow", () => {
  it("covers every action", () => {
    expect([...Object.keys(ROUTES), ...NOT_COMPARED].sort()).toEqual([...SCAN_ACTIONS].sort());
  });

  describe.each(ROLES)("%s", (role) => {
    it.each(Object.keys(ROUTES) as ScanAction[])("%s", async (action) => {
      for (const { handler, method, body, query } of ROUTES[action]!) {
        // A route may stop later for want of data; only being refused counts here.
        const res = await call(idFor(role), handler, method, body, query).catch(() => null);
        expect(res ? refused(res) : false, `${method} ${res?._getStatusCode()} ${res?._getData()}`).toBe(!scanActions(role).includes(action));
      }
    });
  });
});

it("a fix plan is hidden from every member, though the route would let an acting role make one", async () => {
  for (const role of ROLES) {
    const res = await call(idFor(role), fixPlans, "POST", { scanId: SCAN, checkIds: [CHECK.checkId] });
    expect(refused(res), role).toBe(role === "auditor" || role === "member");
    expect(scanActions(role)).not.toContain("fix_plan");
  }
});

describe("GET /api/scans/[id]/rights", () => {
  it("tells each person their own rights, and the owner's tracker", async () => {
    expect((await call(idFor("developer"), rights, "GET"))._getJSONData()).toEqual({ role: "developer", ownerEmail: "boss@x.test", actions: scanActions("developer"), ticketing: true });
    expect((await call(idFor("auditor"), rights, "GET"))._getJSONData().actions).toEqual([]);
    expect((await call(OWNER, rights, "GET"))._getJSONData().actions).toEqual(SCAN_ACTIONS);
  });

  it("answers a stranger as if the scan weren't there", async () => {
    const theirs = await call(idFor("stranger"), rights, "GET");
    const missing = await call(idFor("stranger"), rights, "GET", undefined, { id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb" });
    const nonsense = await call(idFor("stranger"), rights, "GET", undefined, { id: "x" });
    expect([theirs, missing, nonsense].map((r) => [r._getStatusCode(), r._getData()])).toEqual(Array(3).fill([404, JSON.stringify({ error: "Scan not found" })]));
  });

  it("says it couldn't check, rather than guessing a role", async () => {
    m.db.failing.team_members = { message: "secret down" };
    const res = await call(idFor("developer"), rights, "GET");
    expect(res._getStatusCode()).toBe(500);
    expect(res._getData()).not.toContain("secret");
  });

  it("keeps to GET", async () => {
    expect((await call(OWNER, rights, "POST"))._getStatusCode()).toBe(405);
  });
});
