// @vitest-environment node
// What a test added to the customer's systems: our side's route and the
// customer's, against an in-memory database. What testers may do is in
// tester-access.test.ts.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiHandler, NextApiRequest, NextApiResponse } from "next";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";

const h = vi.hoisted(() => ({ auth: vi.fn(), requireAdmin: vi.fn(), team: vi.fn(), customer: vi.fn(), db: { current: null as unknown } }));
const client = vi.hoisted(() => new Proxy({}, { get: (_t, k) => (h.db.current as Record<PropertyKey, unknown>)[k] }));
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: h.auth, supabaseAdmin: client }));
vi.mock("@/lib/adminAuth", () => ({ requireAdmin: h.requireAdmin, twoStepUser: async () => null, supabaseAdmin: client }));
vi.mock("@/lib/engagementNotify", () => ({ notifyTeam: h.team, notifyCustomer: h.customer }));

import admin from "@/pages/api/admin/engagement-leftovers";
import customer from "@/pages/api/engagements/[id]/leftovers";

const EID = "e1000000-0000-4000-8000-000000000001";
const OTHER = "e1000000-0000-4000-8000-000000000002";
const OWNER = "0a000000-0000-4000-8000-000000000001";
const ADMIN = "a1000000-0000-4000-8000-000000000001";
const STRANGER = "0b000000-0000-4000-8000-000000000001";
const L1 = "11000000-0000-4000-8000-000000000001";
const left = (over: object = {}) => ({ id: L1, engagement_id: EID, owner: OWNER, host: "a.example", kind: "account", what: "test-1", how_to_remove: "", status: "there", status_at: "2027-01-01T00:00:00Z", created_by: ADMIN, created_at: "2027-01-01T00:00:00Z", ...over });
const engagement = (id: string, state = "in_window") => ({ id, owner: OWNER, reference: "ENG-1", state });

let db: MemoryDb;
beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => undefined);
  h.team.mockReset().mockResolvedValue(true);
  h.customer.mockReset().mockResolvedValue(true);
  db = memoryDb({
    engagements: [engagement(EID), engagement(OTHER)],
    engagement_scope_hosts: [
      { engagement_id: EID, host: "a.example", included: true, removed_at: null, taken_out_at: null },
      { engagement_id: EID, host: "gone.example", included: false, removed_at: null, taken_out_at: "2027-01-01T00:00:00Z" },
      { engagement_id: EID, host: "never.example", included: false, removed_at: null, taken_out_at: null },
    ],
    engagement_leftovers: [left()],
    audit_logs: [],
  });
  h.db.current = db.client;
});

async function call(handler: NextApiHandler, who: string, method: "GET" | "POST" | "PUT", body?: object, query: Record<string, string> = { id: EID, engagementId: EID }, via = "session") {
  h.auth.mockResolvedValue(who ? { ownerId: who, via } : null);
  h.requireAdmin.mockResolvedValue(who === ADMIN ? ADMIN : null);
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query, body: body as Record<string, unknown> });
  await handler(req, res);
  const raw = String(res._getData());
  return { status: res._getStatusCode(), raw, json: raw.startsWith("{") ? JSON.parse(raw) : {} };
}
const ours = (action: string, more: object = {}) => call(admin, ADMIN, "POST", { engagementId: EID, action, ...more });
const ADD = { host: "A.example", kind: "file", what: "test.txt in /uploads" };
const row = () => db.rows("engagement_leftovers")[0];
const actions = () => db.rows("audit_logs").map((a) => a.action);

describe("our side", () => {
  it("records something, on the record, and lists it without who recorded it", async () => {
    expect((await ours("add", ADD)).status).toBe(201);
    expect(db.rows("engagement_leftovers")[1]).toMatchObject({ engagement_id: EID, owner: OWNER, host: "a.example", kind: "file", how_to_remove: "", created_by: ADMIN });
    expect(actions()).toEqual(["engagement_leftover.added"]);
    const { json, raw } = await call(admin, ADMIN, "GET");
    expect(json.leftovers).toHaveLength(2);
    expect(raw).not.toContain("created_by");
  });

  it("takes one on a system taken out part-way, but not on one never agreed", async () => {
    expect((await ours("add", { ...ADD, host: "gone.example" })).status).toBe(201);
    for (const host of ["never.example", "stranger.example", "not a host"]) expect((await ours("add", { ...ADD, host })).status).toBe(400);
    expect(db.rows("engagement_leftovers")).toHaveLength(2);
  });

  it("refuses a password, in either box", async () => {
    expect((await ours("add", { ...ADD, what: "test-1, password: Hunter2222" })).status).toBe(400);
    expect((await ours("add", { ...ADD, howToRemove: "sign in with password: Hunter2222" })).status).toBe(400);
    expect((await ours("ask_customer", { id: L1, howToRemove: "password is Hunter2222" })).status).toBe(400);
    expect(db.rows("engagement_leftovers")).toHaveLength(1);
    expect(row().status).toBe("there");
  });

  it("can add after a stop, but not before testing or once closed", async () => {
    for (const [state, status] of [["aborted", 201], ["reported", 201], ["authorised", 409], ["closed", 409]] as const) {
      db.rows("engagements")[0].state = state;
      expect((await ours("add", ADD)).status, state).toBe(status);
    }
  });

  it("can always say what became of one, closed or not", async () => {
    db.rows("engagements")[0].state = "closed";
    expect((await ours("removed", { id: L1 })).status).toBe(200);
    expect(row().status).toBe("removed");
    expect(Date.parse(row().status_at as string)).toBeGreaterThan(Date.parse("2027-01-01T00:00:00Z"));
    expect((await ours("removed", { id: L1 })).status).toBe(409);
    expect((await ours("still_there", { id: L1 })).status).toBe(200);
    expect(row().status).toBe("there");
    expect(actions()).toEqual(["engagement_leftover.removed", "engagement_leftover.still_there"]);
  });

  it("tells the customer when asking them, never what or where in the email, and says how on the page", async () => {
    expect((await ours("ask_customer", { id: L1 })).status).toBe(400);
    expect((await ours("ask_customer", { id: L1, howToRemove: "Users, then Delete" })).status).toBe(200);
    expect(row()).toMatchObject({ status: "asked", how_to_remove: "Users, then Delete" });
    expect(h.customer).toHaveBeenCalledTimes(1);
    expect(JSON.stringify(h.customer.mock.calls[0].slice(2))).not.toMatch(/test-1|a\.example/);
    expect((await ours("ask_customer", { id: L1, howToRemove: "Again" })).status).toBe(409);
    expect(h.customer).toHaveBeenCalledTimes(1);
  });

  it("deletes only one that was never settled, and leaves a trace", async () => {
    row().status = "removed";
    expect((await ours("delete", { id: L1 })).status).toBe(409);
    row().status = "there";
    expect((await ours("delete", { id: L1 })).status).toBe(200);
    expect(db.rows("engagement_leftovers")).toHaveLength(0);
    expect(actions()).toEqual(["engagement_leftover.deleted"]);
  });

  it("can't reach one through another engagement", async () => {
    expect((await call(admin, ADMIN, "POST", { engagementId: OTHER, action: "removed", id: L1 })).status).toBe(409);
    expect(row().status).toBe("there");
  });

  it("is shut to anyone else, and says so when it can't read", async () => {
    for (const who of [OWNER, STRANGER, ""]) expect((await call(admin, who, "GET")).status).toBe(403);
    expect((await call(admin, ADMIN, "PUT")).status).toBe(405);
    expect((await call(admin, ADMIN, "GET", undefined, { engagementId: "x" })).status).toBe(400);
    db.fail({ table: "engagement_leftovers", op: "select", message: "down" });
    expect((await call(admin, ADMIN, "GET")).status).toBe(500);
    expect((await ours("add", ADD)).status).toBe(500);
  });
});

describe("the customer", () => {
  it("sees the list, and says when they removed one we asked them to", async () => {
    expect((await call(customer, OWNER, "POST", { id: L1 })).status).toBe(409);
    row().status = "asked";
    const { json, raw } = await call(customer, OWNER, "GET");
    expect(json.leftovers).toEqual([expect.objectContaining({ id: L1, what: "test-1", status: "asked" })]);
    expect(raw).not.toContain("created_by");
    expect((await call(customer, OWNER, "POST", { id: L1 })).status).toBe(200);
    expect(row().status).toBe("customer_removed");
    expect(actions()).toEqual(["engagement_leftover.customer_removed"]);
    expect(h.team).toHaveBeenCalledTimes(1);
  });

  it("is the only one who can say so, and only from a signed-in session", async () => {
    row().status = "asked";
    expect((await call(customer, ADMIN, "GET")).status).toBe(200);
    expect((await call(customer, ADMIN, "POST", { id: L1 })).status).toBe(403);
    expect((await call(customer, STRANGER, "POST", { id: L1 })).status).toBe(404);
    expect((await call(customer, OWNER, "GET", undefined, { id: EID }, "key")).status).toBe(403);
    expect((await call(customer, "", "GET")).status).toBe(401);
    expect(row().status).toBe("asked");
  });

  it("hears that it couldn't be loaded, never that there is nothing, and not in the database's words", async () => {
    db.fail({ table: "engagement_leftovers", op: "select", message: "relation secret_name is down" });
    const { status, raw } = await call(customer, OWNER, "GET");
    expect(status).toBe(500);
    expect(raw).not.toContain("secret_name");
  });
});
