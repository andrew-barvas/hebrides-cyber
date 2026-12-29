// Adding a system to a running test: who may ask, sign, approve and end it, what
// they are shown, what is recorded and who is told. The database steps are tested
// in tests/db/scopeRequests.db.test.ts.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import { fakeDb } from "../../helpers/fakeDb";

const h = vi.hoisted(() => {
  const now: { db: unknown; user: string; via: "session" | "api_key"; admin: string | null; plan: string } = { db: null, user: "", via: "session", admin: null, plan: "ok" };
  const client = new Proxy({}, { get: (_t, p) => (now.db as Record<string | symbol, unknown>)[p] });
  return { now, client, sendEmail: vi.fn() };
});
vi.mock("@/lib/supabaseAdmin", () => ({ supabaseAdmin: h.client, getSupabaseAdmin: () => h.client }));
vi.mock("@/lib/apiAuth", () => ({ supabaseAdmin: h.client, authenticateApiRequest: async () => (h.now.user ? { ownerId: h.now.user, via: h.now.via } : null) }));
vi.mock("@/lib/adminAuth", () => ({ supabaseAdmin: h.client, requireAdmin: async () => h.now.admin }));
vi.mock("@/lib/planAccess", async (o) => ({ ...(await o<object>()), planGate: async () => h.now.plan }));
vi.mock("@/lib/email", async (o) => ({ ...(await o<object>()), sendEmail: h.sendEmail }));

import handler from "@/pages/api/engagements/[id]/scope-requests";

const E1 = "e0000001-0000-4000-8000-000000000001";
const R1 = "f0000001-0000-4000-8000-000000000001";
const OWNER = "c0000001-0000-4000-8000-000000000001";
const ADMIN = "a0000001-0000-4000-8000-000000000001";
const SECOND = "a0000002-0000-4000-8000-000000000001";
const TESTER = "b0000001-0000-4000-8000-000000000001";
const soon = (days: number) => new Date(Date.now() + days * 86_400_000).toISOString();
const START = soon(-1);
const END = soon(5);
let db: ReturnType<typeof fakeDb>;
let asked: Array<[string, Record<string, unknown>]>;
let answers: Record<string, Record<string, unknown>>;

async function call(body?: object, id = E1, method?: "PUT") {
  const { req, res } = createMocks({ method: method ?? (body ? "POST" : "GET"), query: { id }, body });
  await handler(req as never, res as never);
  return { status: res._getStatusCode(), json: res._getData() ? JSON.parse(res._getData()) : null };
}
const as = (user: string, admin = false) => Object.assign(h.now, { user, admin: admin ? user : null });
const mailTo = () => h.sendEmail.mock.calls.map(([m]) => (m as { to: string }).to).sort();
const request = (more: object = {}) => ({ id: R1, engagement_id: E1, owner: OWNER, host: "new.example", put_back: false, reason: "Forgot it", status: "asked", asked_by: ADMIN, asked_at: soon(-0.5), wording: null, signed_by: null, signed_at: null, authorisation_expires_at: null, decided_by: null, decided_at: null, decision_note: null, ...more });
const signed = (more: object = {}) => request({ status: "signed", wording: "I agreed", signed_by: OWNER, signed_at: soon(-0.2), authorisation_expires_at: soon(6), agreed: { windowStart: START, windowEnd: END, testingTimes: [], excludedHosts: ["never.example"] }, ...more });
const audits = () => (db.tables.audit_logs as Array<{ action: string }>).map((a) => a.action).filter((a) => a !== "engagement_evidence.viewed");

beforeEach(() => {
  h.sendEmail.mockReset().mockResolvedValue({ ok: true });
  vi.stubEnv("CONTACT_EMAIL", "team@example.test");
  Object.assign(h.now, { via: "session", plan: "ok" });
  as(OWNER);
  asked = [];
  answers = {
    ask_scope_add: { outcome: "asked", id: R1, put_back: false },
    sign_scope_add: { outcome: "signed", host: "new.example" },
    approve_scope_add: { outcome: "approved", host: "new.example", kind: "added", version: 2 },
    end_scope_add: { outcome: "ended", host: "new.example" },
  };
  db = fakeDb({
    users: [{ id: OWNER, email: "cara@customer.test" }, { id: TESTER, email: "tess@example.test" }, { id: ADMIN, email: "ada@example.test" }, { id: SECOND, email: "sam@example.test" }],
    engagements: [{ id: E1, owner: OWNER, reference: "ENG-1", state: "in_window", window_start: START, window_end: END, expires_at: soon(6) }],
    engagement_scope_hosts: [
      { engagement_id: E1, owner: OWNER, host: "a.example", included: true, removed_at: null, taken_out_at: null },
      { engagement_id: E1, owner: OWNER, host: "never.example", included: false, removed_at: null, taken_out_at: null },
      { engagement_id: E1, owner: OWNER, host: "out.example", included: false, removed_at: null, taken_out_at: soon(-0.5) },
    ],
    engagement_testing_windows: [],
    engagement_scope_requests: [request()],
    engagement_scope_versions: [],
    verifications: ["a.example", "new.example", "out.example", "never.example"].map((domain) => ({ id: `v-${domain}`, owner: OWNER, domain, verified_at: soon(-10), expires_at: null })),
    assets: [{ id: "asset-1", owner: OWNER, kind: "web_host", asset_key: "new.example", display_name: "Shop", ownership_mark: null, status: "active" }, ...["a.example", "never.example", "out.example"].map((k) => ({ id: k, owner: OWNER, kind: "web_host", asset_key: k, display_name: null, ownership_mark: null, status: "active" }))],
    engagement_tester_access: [{ engagement_id: E1, tester_id: TESTER, ends_at: soon(2), removed_at: null }],
    audit_logs: [],
  });
  for (const name of Object.keys(answers)) db.functions[name] = (args) => (asked.push([name, args]), answers[name]);
  h.now.db = db;
});

describe("asking for a system to be added", () => {
  const ask = { action: "ask", host: " New.Example ", reason: "Forgot it" };

  it("lets the customer ask, records it and tells us", async () => {
    expect(await call(ask)).toMatchObject({ status: 201, json: { ok: true } });
    expect(asked).toEqual([["ask_scope_add", { p_engagement_id: E1, p_host: "new.example", p_reason: "Forgot it", p_by: OWNER, p_asset_id: "asset-1" }]]);
    expect(audits()).toEqual(["engagement_scope.add_asked"]);
    expect(mailTo()).toEqual(["team@example.test"]);
  });

  it("lets an admin ask, and tells the customer there is something to read and sign", async () => {
    as(ADMIN, true);
    expect((await call(ask)).status).toBe(201);
    expect(asked[0][1].p_by).toBe(ADMIN);
    expect(mailTo()).toEqual(["cara@customer.test"]);
    expect(JSON.stringify(h.sendEmail.mock.calls)).not.toMatch(/new\.example|Forgot it/i);
  });

  it.each([
    ["no proof", () => (db.tables.verifications = [])],
    ["a proof that ran out", () => Object.assign(db.tables.verifications[1], { expires_at: soon(-1) })],
    ["marked to leave alone", () => Object.assign(db.tables.assets[0], { ownership_mark: "excluded" })],
    ["a mark that can't be read", () => (db.failing.assets = { message: "down" })],
  ])("refuses one with %s, before the database is asked", async (_why, change) => {
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    change();
    expect((await call(ask)).status).toBeGreaterThanOrEqual(409);
    expect(asked).toEqual([]);
    expect(h.sendEmail).not.toHaveBeenCalled();
  });

  it.each(["*.example", "https://new.example", "new.example/path"])("refuses %s, which isn't one system", async (host) => {
    expect((await call({ ...ask, host })).status).toBe(400);
    expect(asked).toEqual([]);
  });

  it("needs a reason, and won't keep one with a password in it", async () => {
    expect((await call({ ...ask, reason: " " })).status).toBe(400);
    expect((await call({ ...ask, reason: "log in with password=Winter2026!xyz" })).status).toBe(400);
    expect(asked).toEqual([]);
  });

  it.each([["already_in", /already in/], ["ruled_out", /new test/], ["already_asked", /already/], ["not_running", /running/], ["ended", /ended/], ["too_many", /too many/i]])("says why when it is %s, and tells nobody", async (outcome, words) => {
    answers.ask_scope_add = { outcome };
    const r = await call(ask);
    expect(r.status).toBe(409);
    expect(r.json.error).toMatch(words);
    expect(audits()).toEqual([]);
    expect(h.sendEmail).not.toHaveBeenCalled();
  });
});

describe("signing", () => {
  const wording = async () => (await call()).json.requests[0].wording as string;

  it("shows the customer the exact words, naming what must not be tested but not what was only taken out", async () => {
    const shown = await wording();
    expect(shown).toMatch(/^I own new\.example/);
    expect(shown).toContain("ENG-1");
    expect(shown).toContain("must not be tested: never.example.");
    expect(shown).not.toContain("out.example");
  });

  it("stores those words and terms, never what was sent, and ends no later than the test's own expiry", async () => {
    expect((await call({ action: "sign", requestId: R1, agree: true, wording: await wording() })).status).toBe(200);
    const [name, args] = asked[0];
    expect(name).toBe("sign_scope_add");
    expect(args).toMatchObject({ p_request_id: R1, p_by: OWNER, p_wording: await wording(), p_agreed: { windowStart: START, windowEnd: END, testingTimes: [], excludedHosts: ["never.example"] } });
    expect(args.p_expires_at).toBe((db.tables.engagements[0] as { expires_at: string }).expires_at);
    expect(audits()).toEqual(["engagement_scope.add_signed"]);
    expect(mailTo()).toEqual(["team@example.test"]);
  });

  it("refuses other words, or a box that isn't ticked", async () => {
    expect(await call({ action: "sign", requestId: R1, agree: true, wording: "I agree to anything" })).toMatchObject({ status: 409, json: { error: expect.stringMatching(/changed/) } });
    expect((await call({ action: "sign", requestId: R1, agree: false, wording: await wording() })).status).toBe(400);
    expect(asked).toEqual([]);
  });

  it("is only for the customer", async () => {
    const shown = await wording();
    as(ADMIN, true);
    expect((await call({ action: "sign", requestId: R1, agree: true, wording: shown })).status).toBe(403);
    expect(asked).toEqual([]);
  });

  it("checks the plan and the proof again", async () => {
    const shown = await wording();
    h.now.plan = "denied";
    expect((await call({ action: "sign", requestId: R1, agree: true, wording: shown })).status).toBe(403);
    h.now.plan = "error";
    expect((await call({ action: "sign", requestId: R1, agree: true, wording: shown })).status).toBe(500);
    h.now.plan = "ok";
    db.tables.verifications = [];
    expect((await call({ action: "sign", requestId: R1, agree: true, wording: shown })).status).toBe(409);
    expect(asked).toEqual([]);
  });

  it("waits when a permission signed today would run out before the window does", async () => {
    Object.assign(db.tables.engagements[0], { window_end: soon(40), expires_at: soon(41) });
    expect(await call({ action: "sign", requestId: R1, agree: true, wording: await wording() })).toMatchObject({ status: 409, json: { error: expect.stringMatching(/30 days/) } });
    expect(asked).toEqual([]);
  });
});

describe("approving", () => {
  const approve = { action: "approve", requestId: R1 };
  beforeEach(() => {
    db.tables.engagement_scope_requests = [signed()];
    as(SECOND, true);
  });

  it("adds it, records who, and tells the customer and the testers without naming it", async () => {
    expect(await call(approve)).toMatchObject({ status: 200, json: { ok: true } });
    expect(asked).toEqual([["approve_scope_add", { p_engagement_id: E1, p_request_id: R1, p_by: SECOND }]]);
    expect(db.tables.audit_logs.at(-1)).toMatchObject({ action: "engagement_scope.add_approved", actor: SECOND, metadata: { host: "new.example", version: 2 } });
    expect(mailTo()).toEqual(["cara@customer.test", "tess@example.test"]);
    expect(JSON.stringify(h.sendEmail.mock.calls)).not.toContain("new.example");
  });

  it("is never for the customer, even one who is also an admin", async () => {
    as(OWNER);
    expect((await call(approve)).status).toBe(403);
    as(OWNER, true);
    expect((await call(approve)).status).toBe(403);
    expect(asked).toEqual([]);
  });

  it("checks the proof again, and that what was signed still covers the test", async () => {
    db.tables.verifications = [];
    expect((await call(approve)).status).toBe(409);
    db.tables.verifications = [{ owner: OWNER, domain: "new.example", verified_at: soon(-10), expires_at: null }];
    db.tables.engagement_testing_windows = [{ id: "w", engagement_id: E1, starts_at: soon(1), ends_at: soon(9), removed_at: null }];
    expect(await call(approve)).toMatchObject({ status: 409, json: { error: expect.stringMatching(/changed/) } });
    expect(asked).toEqual([]);
  });

  it.each([["same_person", /someone else/i], ["not_signed", /signed/], ["not_open", /already/], ["signature_expired", /run out/], ["in_another_test", /another test/], ["ended", /ended/]])("says why when it is %s, and nobody is told", async (outcome, words) => {
    answers.approve_scope_add = { outcome };
    const r = await call(approve);
    expect(r.status).toBe(409);
    expect(r.json.error).toMatch(words);
    expect(audits()).toEqual([]);
    expect(h.sendEmail).not.toHaveBeenCalled();
  });

  it("still counts when nobody can be told", async () => {
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    h.sendEmail.mockRejectedValue(new Error("mail down"));
    expect((await call(approve)).status).toBe(200);
  });
});

describe("ending a request", () => {
  it("lets the customer withdraw one, and tells us", async () => {
    expect((await call({ action: "withdraw", requestId: R1 })).status).toBe(200);
    expect(asked[0][1]).toMatchObject({ p_status: "withdrawn", p_by: OWNER, p_note: null });
    expect(audits()).toEqual(["engagement_scope.add_withdrawn"]);
    expect(mailTo()).toEqual(["team@example.test"]);
  });

  it("lets an admin refuse one with a reason, and tells the customer", async () => {
    as(ADMIN, true);
    expect((await call({ action: "refuse", requestId: R1, note: "Too close to the end" })).status).toBe(200);
    expect(asked[0][1]).toMatchObject({ p_status: "refused", p_note: "Too close to the end" });
    expect(audits()).toEqual(["engagement_scope.add_refused"]);
    expect(mailTo()).toEqual(["cara@customer.test"]);
  });

  it("keeps each side to its own", async () => {
    expect((await call({ action: "refuse", requestId: R1, note: "No" })).status).toBe(403);
    as(ADMIN, true);
    expect((await call({ action: "withdraw", requestId: R1 })).status).toBe(403);
    expect(asked).toEqual([]);
  });
});

describe("what each side sees", () => {
  beforeEach(() => {
    db.tables.engagement_scope_requests = [signed(), request({ id: "f2", host: "old.example", asked_at: soon(-0.8), status: "approved", asked_by: OWNER, decided_by: ADMIN, decided_at: soon(-0.1), wording: "Old words", signed_at: soon(-0.3) })];
    db.tables.engagement_scope_versions = [
      { engagement_id: E1, version: 1, kind: "authorised", host: null, in_scope: ["a.example"], excluded: ["never.example"], taken_out: [], asked_by: null, signed_by: OWNER, approved_by: ADMIN, created_at: START },
      { engagement_id: E1, version: 2, kind: "added", host: "old.example", in_scope: ["a.example", "old.example"], excluded: [], taken_out: [], asked_by: OWNER, signed_by: OWNER, approved_by: ADMIN, created_at: soon(-0.1) },
    ];
  });

  it("tells the customer who asked and what stands, never which of our staff it was", async () => {
    const { json } = await call();
    expect(json.canAsk).toBe(true);
    expect(json.requests).toMatchObject([{ id: R1, status: "signed", askedByCustomer: false, wording: "I agreed", asker: null }, { host: "old.example", askedByCustomer: true, approver: null }]);
    expect(json.versions).toMatchObject([{ version: 1, kind: "authorised", inScope: ["a.example"] }, { version: 2, host: "old.example", askedByCustomer: true }]);
    expect(JSON.stringify(json)).not.toMatch(/ada@|sam@|a0000001|a0000002/);
  });

  it("names people for an admin, and says when they can't approve it themselves", async () => {
    as(ADMIN, true);
    const mine = (await call()).json;
    expect(mine.requests[0]).toMatchObject({ asker: "ada@example.test", canApprove: false });
    expect(mine.versions[1]).toMatchObject({ approver: "ada@example.test" });
    as(SECOND, true);
    expect((await call()).json.requests[0].canApprove).toBe(true);
  });

  it("offers proved sites that aren't in the test or ruled out", async () => {
    expect((await call()).json.choices.map((c: { host: string }) => c.host)).toEqual(["out.example"]);
    db.tables.engagement_scope_requests = [];
    expect((await call()).json.choices.map((c: { host: string }) => c.host)).toEqual(["new.example", "out.example"]);
  });

  it("shows an open request as lapsed once the window has ended", async () => {
    Object.assign(db.tables.engagements[0], { window_end: soon(-0.1) });
    const { json } = await call();
    expect(json).toMatchObject({ canAsk: false, choices: [], requests: [{ status: "lapsed" }, { status: "approved" }] });
  });
});

describe("who gets in", () => {
  it("someone else's engagement looks like one that isn't there, to a tester on it too", async () => {
    as(TESTER);
    expect((await call()).status).toBe(404);
    expect((await call({ action: "ask", host: "new.example", reason: "x" })).status).toBe(404);
    expect(asked).toEqual([]);
  });

  it("needs a signed-in session", async () => {
    h.now.via = "api_key";
    expect((await call()).status).toBe(403);
    as("");
    expect((await call()).status).toBe(401);
    expect((await call({}, E1, "PUT")).status).toBe(405);
  });

  it("a request that isn't there is a 404 for every action", async () => {
    db.tables.engagement_scope_requests = [];
    expect((await call({ action: "sign", requestId: R1, agree: true, wording: "x" })).status).toBe(404);
    as(SECOND, true);
    expect((await call({ action: "approve", requestId: R1 })).status).toBe(404);
  });

  it("says it failed when the database does, without the database's words", async () => {
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    db.failing.ask_scope_add = { message: "relation secret_thing" };
    const r = await call({ action: "ask", host: "new.example", reason: "x" });
    expect(r.status).toBe(500);
    expect(JSON.stringify(r.json)).not.toContain("secret_thing");
    db.failing.ask_scope_add = { code: "PGRST202", message: "x" };
    expect((await call({ action: "ask", host: "new.example", reason: "x" })).status).toBe(503);
    db.failing.engagement_scope_requests = { message: "secret_thing" };
    expect((await call()).status).toBe(500);
  });
});
