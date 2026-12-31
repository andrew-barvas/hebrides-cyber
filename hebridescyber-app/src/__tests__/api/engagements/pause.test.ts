// Pausing and restarting a test (POST, DELETE /api/engagements/{id}/pause), with
// real rows in a stand-in database. The columns' own rules are tested in
// tests/db/engagementPause.db.test.ts.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { fakeDb } from "../../helpers/fakeDb";

const h = vi.hoisted(() => ({
  now: {} as { db: ReturnType<typeof import("../../helpers/fakeDb").fakeDb> },
  auth: vi.fn(),
  admin: vi.fn(),
  tester: vi.fn(),
  customer: vi.fn(),
  team: vi.fn(),
  testers: vi.fn(),
}));
const client = vi.hoisted(() => new Proxy({}, { get: (_t, k) => (h.now.db as unknown as Record<string | symbol, unknown>)[k] }));
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: h.auth, supabaseAdmin: client }));
vi.mock("@/lib/adminAuth", () => ({ requireAdmin: h.admin, supabaseAdmin: client }));
vi.mock("@/lib/engagementStaff", () => ({ requireTester: h.tester }));
vi.mock("@/lib/engagementAlerts", () => ({ alertCustomer: h.customer }));
vi.mock("@/lib/engagementNotify", () => ({ notifyTeam: h.team, notifyTesters: h.testers }));

import handler, { config } from "@/pages/api/engagements/[id]/pause";

const ID = "e1000000-0000-4000-8000-000000000001";
const OWNER = "a1000000-0000-4000-8000-000000000001";
const ADMIN = "a2000000-0000-4000-8000-000000000002";
const STRANGER = "a3000000-0000-4000-8000-000000000003";
const day = (n: number) => new Date(Date.now() + n * 86_400_000).toISOString();

let db: ReturnType<typeof fakeDb>;
const row = () => db.tables.engagements[0];
const audits = () => (db.tables.audit_logs ?? []).map((a) => a.action);

beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => undefined);
  for (const fn of [h.auth, h.admin, h.tester, h.customer, h.team, h.testers]) fn.mockReset();
  as(OWNER);
  db = fakeDb({
    engagements: [{ id: ID, owner: OWNER, reference: "ENG-1", state: "in_window", window_start: day(-1), window_end: day(5), expires_at: day(9), customer_paused_at: null, customer_pause_reason: null, team_paused_at: null, team_pause_reason: null }],
    engagement_testing_windows: [],
  });
  h.now.db = db;
});

function as(who: string, admin = who === ADMIN) {
  h.auth.mockResolvedValue({ ownerId: who, via: "session" });
  h.admin.mockResolvedValue(admin ? who : null);
  h.tester.mockResolvedValue(null);
}
async function call(method: "POST" | "DELETE" | "GET", body?: object, query: Record<string, string> = {}) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query: { id: ID, ...query }, body: body as Record<string, unknown> });
  await handler(req, res);
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  return { status: res._getStatusCode(), body: res._getJSONData() as any };
}

describe("pausing", () => {
  it("holds the test, changes nothing else, and tells everyone once", async () => {
    const { state, window_end, expires_at } = row();
    const first = await call("POST", { reason: " A big release today " });
    expect(first).toMatchObject({ status: 200, body: { pauses: [{ by: "customer", reason: "A big release today" }] } });
    expect(row()).toMatchObject({ state, window_end, expires_at, customer_pause_reason: "A big release today", team_paused_at: null });
    const at = row().customer_paused_at;
    expect((await call("POST", { reason: "Again" })).status).toBe(200);
    expect(row()).toMatchObject({ customer_paused_at: at, customer_pause_reason: "A big release today" });
    expect(audits()).toEqual(["engagement.paused"]);
    expect(h.customer).toHaveBeenCalledTimes(1);
    expect(h.customer.mock.calls[0].slice(2)).toEqual(["paused", `customer ${at}`]);
    expect(h.team).toHaveBeenCalledWith("ENG-1", expect.stringContaining("The customer paused testing"));
    expect(h.testers).toHaveBeenCalledTimes(1);
  });

  it("is never refused for its reason, and hides a password in one", async () => {
    expect(config).toEqual({ api: { bodyParser: false } });
    expect((await call("POST", { reason: 42 as unknown as string })).status).toBe(200);
    expect(row().customer_pause_reason).toBeNull();
    as(ADMIN);
    await call("POST", { reason: `${"a ".repeat(230)}password=Winter2026Winter2026Winter2026` });
    expect(row().team_pause_reason).toContain("[hidden");
  });

  it.each(["booked", "scoped", "reported", "closed", "aborted"])("is 409 when %s", async (state) => {
    row().state = state;
    expect((await call("POST")).status).toBe(409);
    expect((await call("DELETE")).status).toBe(409);
    expect(row().customer_paused_at).toBeNull();
    expect(h.customer).not.toHaveBeenCalled();
  });

  it("tries once more after a passing fault, and says so when it still fails", async () => {
    const from = db.from;
    let faults = 1;
    db.from = (table) => {
      if (table === "engagements" && faults-- > 0) throw new Error("blip");
      return from(table);
    };
    expect((await call("POST")).status).toBe(200);
    db.failing.engagements = { message: "secret detail" };
    const failed = await call("POST");
    expect(failed.status).toBe(500);
    expect(JSON.stringify(failed.body)).not.toContain("secret detail");
  });
});

describe("restarting", () => {
  it("lifts your own pause and says whether testing may run now", async () => {
    await call("POST");
    expect(await call("DELETE")).toEqual({ status: 200, body: { pauses: [], testingNow: { allowed: true } } });
    expect(row()).toMatchObject({ customer_paused_at: null, customer_pause_reason: null });
    expect(audits()).toEqual(["engagement.paused", "engagement.restarted"]);
    expect(h.customer.mock.calls.map((c) => c[2])).toEqual(["paused", "restarted"]);
  });

  it("doesn't bring back a test whose window has closed", async () => {
    await call("POST");
    row().window_end = day(-0.5);
    expect((await call("DELETE")).body.testingNow).toEqual({ allowed: false, why: "Outside the agreed window" });
  });

  it("can't lift the other side's pause, either way", async () => {
    await call("POST");
    as(ADMIN);
    const theirs = await call("DELETE");
    expect(theirs).toMatchObject({ status: 409, body: { error: expect.stringContaining("only they can restart it") } });
    await call("POST", { reason: "We broke something" });
    as(OWNER);
    // Theirs is lifted, ours still holds, and nobody is told testing is back.
    expect(await call("DELETE")).toMatchObject({ status: 200, body: { pauses: [{ by: "team" }], testingNow: { allowed: false, why: "Testing is paused" } } });
    expect(h.customer.mock.calls.map((c) => c[2])).not.toContain("restarted");
    expect(await call("DELETE")).toMatchObject({ status: 409, body: { error: expect.stringContaining("only we can restart it") } });
    expect(row().team_paused_at).toBeTruthy();
  });

  it("lifts only the pause the page was showing", async () => {
    const [old, now] = [day(-1), day(0)];
    Object.assign(row(), { team_paused_at: now, team_pause_reason: "Server is struggling" });
    as(ADMIN);
    expect(await call("DELETE", undefined, { seen: old })).toMatchObject({ status: 409, body: { error: expect.stringContaining("has changed"), pauses: [{ reason: "Server is struggling" }] } });
    expect((await call("DELETE", undefined, { seen: "yesterday" })).status).toBe(400);
    expect(row().team_paused_at).toBe(now);
    expect(await call("DELETE", undefined, { seen: now })).toMatchObject({ status: 200, body: { pauses: [] } });
  });

  it("lets an admin testing their own account lift both", async () => {
    Object.assign(row(), { customer_paused_at: day(0), team_paused_at: day(0) });
    as(OWNER, true);
    expect((await call("DELETE")).body.pauses).toEqual([]);
  });

  it("does nothing to a test that isn't paused", async () => {
    expect((await call("DELETE")).status).toBe(200);
    expect(audits()).toEqual([]);
    expect(h.customer).not.toHaveBeenCalled();
  });

  it("passes on a tester's own reason when we had paused it already", async () => {
    as(ADMIN);
    await call("POST", { reason: "Planned work" });
    as(STRANGER);
    // A check that fails once doesn't stand in the way.
    h.tester.mockResolvedValueOnce(null).mockResolvedValue({ id: STRANGER, assignments: [{}] });
    expect((await call("POST", { reason: "The site fell over" })).status).toBe(200);
    expect(row().team_pause_reason).toBe("Planned work");
    expect(db.tables.audit_logs.at(-1)).toMatchObject({ metadata: { by: "tester", reason: "The site fell over", already_paused: true } });
    expect(h.team).toHaveBeenLastCalledWith("ENG-1", expect.stringContaining("Speak to them before you restart it"));
  });

  it("can't be done by a tester", async () => {
    as(STRANGER);
    h.tester.mockResolvedValue({ id: STRANGER, assignments: [{}] });
    expect((await call("POST")).status).toBe(200);
    expect((await call("DELETE")).status).toBe(403);
    expect(row().team_paused_at).toBeTruthy();
  });
});

describe("who may ask", () => {
  it("answers 404 to anyone else, 403 to an API key, 401 to nobody and 405 to other methods", async () => {
    as(STRANGER);
    for (const method of ["POST", "DELETE"] as const) expect((await call(method)).status).toBe(404);
    h.auth.mockResolvedValue({ ownerId: OWNER, via: "api_key" });
    for (const method of ["POST", "DELETE"] as const) expect((await call(method)).status).toBe(403);
    h.auth.mockResolvedValue(null);
    expect((await call("POST")).status).toBe(401);
    expect((await call("GET")).status).toBe(405);
    expect(row().customer_paused_at).toBeNull();
  });
});
