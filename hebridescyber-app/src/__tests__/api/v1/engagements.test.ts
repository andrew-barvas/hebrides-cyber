// GET /api/v1/engagements and below, with the real key check over an in-memory
// database. What each answer may hold is proved in engagementApi.test.ts; here:
// who gets one, the report, paging, limits and errors.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiHandler, NextApiRequest, NextApiResponse } from "next";
import { fakeDb, type FakeDb } from "@/__tests__/helpers/fakeDb";
import { engagementFindingsSchema, engagementListSchema, engagementReportSchema, engagementSchema } from "@/lib/apiContract/schemas";
import { expectContract } from "@/lib/apiContract/testContract";
import { mintApiKey } from "@/lib/apiKeys";
import { DEFAULT_KEY_SCOPES, LEGACY_SCOPES } from "@/lib/apiScopes";
import { engagementReportJson } from "@/lib/engagementReportJson";
import { loadEngagementReportForPdf } from "@/lib/engagementReportPdf";
import type { SupabaseClient } from "@supabase/supabase-js";

const m = vi.hoisted(() => ({ db: null as unknown, rate: vi.fn() }));
vi.mock("@/lib/supabaseAdmin", () => {
  const client = new Proxy({}, { get: (_t, prop) => (prop === "auth" ? { getUser: async (token: string) => ({ data: { user: token.startsWith("user-") ? { id: token.slice(5), factors: [] } : null }, error: null }) } : (m.db as Record<string | symbol, unknown>)[prop]) });
  return { getSupabaseAdmin: () => client, supabaseAdmin: client };
});
vi.mock("@/lib/sessionAssurance", () => ({ sessionMayAct: () => true }));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: m.rate, getClientIp: () => null }));

import list from "@/pages/api/v1/engagements/index";
import one from "@/pages/api/v1/engagements/[id]";
import findings from "@/pages/api/v1/engagements/[id]/findings";
import report from "@/pages/api/v1/engagements/[id]/report";

const MINE = "e1000000-0000-4000-8000-000000000001";
const THEIRS = "e2000000-0000-4000-8000-000000000002";
const NOBODYS = "e9000000-0000-4000-8000-000000000009";
const RID = "b1000000-0000-4000-8000-000000000001";
const [key, narrow, old, staff] = [mintApiKey(), mintApiKey(), mintApiKey(), mintApiKey()];
const ROUTES = [["list", list], ["one", one], ["findings", findings], ["report", report]] as const;
const BELOW = ROUTES.slice(1);

let db: FakeDb;
const finding = (n: number, over: object = {}) => ({ id: `f${n}`, engagement_id: MINE, owner: "ann", host: "a.example", check_id: `manual:${n}`, area: "ATHN", severity: "high", cvss_vector: null, title: `Finding ${n}`, evidence: "Proof", business_impact: "", remediation: "Fix", attack_refs: [], status: "confirmed", found_at: "2026-12-02T09:00:00Z", ...over });
beforeEach(() => {
  m.rate.mockReset().mockResolvedValue({ allowed: true, retryAfterSeconds: 0 });
  vi.spyOn(console, "error").mockImplementation(() => {});
  const engagement = (id: string, owner: string, reference: string) => ({ id, owner, reference, state: "reported", created_at: "2026-11-01T00:00:00Z", window_start: null, window_end: null, closed_at: null, aborted_at: null, coverage_lists: ["web"] });
  const apiKey = (id: string, k: typeof key, scopes: readonly string[], owner = "ann") => ({ id, owner, key_hash: k.key_hash, revoked_at: null, scopes });
  db = fakeDb({
    api_keys: [apiKey("k1", key, ["engagements:read"]), apiKey("k2", narrow, ["findings:read", "summary:read"]), apiKey("k3", old, DEFAULT_KEY_SCOPES), apiKey("k4", staff, ["engagements:read"], "admin-1")],
    users: [{ id: "admin-1", is_admin: true }],
    team_members: [{ team_id: "t1", user_id: "carl", role: "admin" }], teams: [{ id: "t1", owner_id: "ann" }],
    engagements: [engagement(MINE, "ann", "HC-1"), engagement(THEIRS, "bob", "BOBS-REF")],
    engagement_findings: [finding(1), finding(2, { severity: "critical" }), finding(3, { severity: "low" }), finding(4, { status: "draft", title: "DRAFTED" })],
    engagement_reports: [{ id: RID, engagement_id: MINE, owner: "ann", status: "published", summary: "The summary", published_at: "2026-12-10T00:00:00Z", acknowledged_at: null }],
    engagement_report_items: [1, 2, 3].map((n) => ({ ...finding(n, { severity: ["high", "critical", "low"][n - 1] }), id: `i${n}`, report_id: RID, included: true, priority: n, outcome: "confirmed", exploitability_band: null, analyst_note: "", retest_status: "not_retested", retested_at: null })),
    engagement_scope_hosts: [], engagement_coverage: [], engagement_activity: [], engagement_retests: [], engagement_retest_items: [], engagement_fix_dates: [], engagement_finding_work: [], finding_lifecycle: [], finding_triage: [],
  });
  m.db = db;
});

async function call(handler: NextApiHandler, query: Record<string, string> = {}, bearer: string = key.plaintext, method: RequestMethod = "GET") {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query, headers: { authorization: `Bearer ${bearer}` } });
  await handler(req, res);
  const text = String(res._getData());
  return { status: res._getStatusCode(), text, json: text ? JSON.parse(text) : {}, headers: res._getHeaders() };
}

describe("who may read", () => {
  it.each(ROUTES)("%s needs a key that was given engagements:read", async (_n, handler) => {
    expect((await call(handler, { id: MINE })).status).toBe(200);
    for (const k of [narrow, old]) {
      const refused = await call(handler, { id: MINE }, k.plaintext);
      expect([refused.status, refused.json.code]).toEqual([403, "insufficient_scope"]);
      expect(refused.text).not.toContain("HC-1");
    }
    expect((await call(handler, { id: MINE }, mintApiKey().plaintext)).status).toBe(401);
  });

  it("no key from before the scope has it", () => {
    expect([...LEGACY_SCOPES, ...DEFAULT_KEY_SCOPES]).not.toContain("engagements:read");
  });

  it.each(BELOW)("%s answers another account's id exactly like one that doesn't exist", async (_n, handler) => {
    const theirs = await call(handler, { id: THEIRS });
    expect(theirs.status).toBe(404);
    for (const id of [NOBODYS, "not-an-id"]) {
      const none = await call(handler, { id });
      expect([none.status, none.text]).toEqual([theirs.status, theirs.text]);
    }
  });

  it.each(BELOW)("%s has no way in for staff or a team member", async (_n, handler) => {
    expect((await call(handler, { id: MINE }, staff.plaintext)).status).toBe(404);
    for (const who of ["user-admin-1", "user-carl"]) expect((await call(handler, { id: MINE }, who)).status, who).toBe(404);
    expect((await call(handler, { id: MINE }, "user-ann")).status).toBe(200);
  });

  it("lists only the account's own", async () => {
    const mine = await call(list);
    expect(mine.json.engagements.map((e: { reference: string }) => e.reference)).toEqual(["HC-1"]);
    for (const who of [staff.plaintext, "user-carl"]) expect((await call(list, {}, who)).json).toEqual({ engagements: [], next_cursor: null });
  });
});

describe("the answers", () => {
  it("match the contract, and aren't kept by a cache", async () => {
    for (const [handler, schema] of [[list, engagementListSchema], [one, engagementSchema], [findings, engagementFindingsSchema], [report, engagementReportSchema]] as const) {
      const r = await call(handler, { id: MINE });
      expectContract(schema, r.json);
      expect(r.headers["cache-control"]).toBe("private, no-store");
      expect(r.text).not.toMatch(/DRAFTED|BOBS-REF/);
    }
  });

  it("the report is the customer's own JSON file, whatever is in it", async () => {
    const got = (await call(report, { id: MINE })).json;
    const file = JSON.parse(JSON.stringify(engagementReportJson((await loadEngagementReportForPdf(db as unknown as SupabaseClient, RID))!)));
    expect({ ...got, generated_at: "" }).toEqual({ ...file, generated_at: "" });
    expect(got.report.summary).toBe("The summary");
  });

  it("a report that isn't published is a 404, and so is one that was never drafted", async () => {
    const none = await call(report, { id: NOBODYS });
    db.tables.engagement_reports[0].status = "draft";
    const draft = await call(report, { id: MINE });
    expect([draft.status, draft.text]).toEqual([404, none.text]);
    db.tables.engagement_reports = [];
    expect((await call(report, { id: MINE })).status).toBe(404);
  });
});

describe("paging", () => {
  const titles = (r: { json: { findings: Array<{ title: string }> } }) => r.json.findings.map((f) => f.title);
  it("goes through the findings worst first, once each, and stops", async () => {
    const first = await call(findings, { id: MINE, limit: "2" });
    expect(titles(first)).toEqual(["Finding 2", "Finding 1"]);
    const second = await call(findings, { id: MINE, limit: "2", cursor: first.json.next_cursor });
    expect(titles(second)).toEqual(["Finding 3"]);
    expect(second.json.next_cursor).toBeNull();
  });

  it("goes through the engagements too", async () => {
    db.tables.engagements.push({ ...db.tables.engagements[0], id: NOBODYS, reference: "HC-2", created_at: "2026-12-01T00:00:00Z" });
    const first = await call(list, { limit: "1" });
    expect(first.json.engagements[0].reference).toBe("HC-2");
    expect((await call(list, { limit: "1", cursor: first.json.next_cursor })).json).toMatchObject({ engagements: [{ reference: "HC-1" }], next_cursor: null });
  });

  it("refuses a limit or cursor that isn't one", async () => {
    const bad: Array<Record<string, string>> = [{ limit: "0" }, { limit: "101" }, { limit: "x" }, { cursor: "nonsense" }];
    for (const q of bad) for (const h of [list, findings]) expect((await call(h, { id: MINE, ...q })).status, JSON.stringify(q)).toBe(400);
  });
});

describe("limits and failures", () => {
  it.each(ROUTES)("%s is rate limited for the account, and only reads", async (_n, handler) => {
    for (const method of ["POST", "PATCH", "PUT", "DELETE"] as const) {
      const r = await call(handler, { id: MINE }, key.plaintext, method);
      expect([r.status, r.headers.allow]).toEqual([405, "GET"]);
    }
    m.rate.mockResolvedValue({ allowed: false, retryAfterSeconds: 30 });
    const r = await call(handler, { id: MINE });
    expect([r.status, r.headers["retry-after"], r.json.retry_after_seconds]).toEqual([429, "30", 30]);
    expect(m.rate).toHaveBeenLastCalledWith("ann", "api-engagements", expect.anything());
  });

  it.each(ROUTES)("%s: a failed read is an error, a missing table is a 503, and neither says why", async (_n, handler) => {
    db.failing.engagements = { message: "secret column" };
    const failed = await call(handler, { id: MINE });
    expect(failed.status).toBe(500);
    expect(failed.text).not.toContain("secret column");
    db.failing.engagements = { code: "42P01", message: "secret column" };
    expect((await call(handler, { id: MINE })).status).toBe(503);
  });

  it("a report that can't be read whole is an error", async () => {
    db.failing.engagement_report_items = { message: "secret column" };
    const r = await call(report, { id: MINE });
    expect([r.status, r.text.includes("secret column")]).toEqual([500, false]);
  });
});
