// @vitest-environment node
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import type { FakeQuery, FakeResult } from "@/lib/questionnaire/fakeSupabase";

const { authMock, gateMock, auditMock, rateMock, state } = vi.hoisted(() => ({
  authMock: vi.fn(),
  gateMock: vi.fn(),
  auditMock: vi.fn(),
  rateMock: vi.fn(),
  state: { resolve: (() => ({ data: [] })) as (q: FakeQuery) => FakeResult, calls: [] as FakeQuery[] },
}));
vi.mock("@/lib/apiAuth", async () => {
  const { fakeSupabase } = await import("@/lib/questionnaire/fakeSupabase");
  const f = fakeSupabase((q) => state.resolve(q));
  state.calls = f.calls;
  return { authenticateApiRequest: authMock, supabaseAdmin: f.client };
});
vi.mock("@/lib/planAccess", () => ({ planGate: gateMock }));
vi.mock("@/lib/audit", () => ({ logAuditEvent: auditMock }));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: rateMock }));

import listHandler from "@/pages/api/suppliers";
import itemHandler from "@/pages/api/suppliers/[id]";

const ID = "11111111-1111-4111-8111-111111111111";
const missing = { error: { message: "relation does not exist", code: "42P01" } };
const broken = { error: { message: "secret_col is broken" } };

async function call(handler: typeof listHandler, method: RequestMethod, opts: { body?: unknown; query?: Record<string, string> } = {}) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body: opts.body as Record<string, unknown>, query: opts.query });
  await handler(req, res);
  return { status: res.statusCode, body: res._getJSONData() as Record<string, unknown> };
}
const one = (method: RequestMethod, body?: unknown, id = ID) => call(itemHandler, method, { body, query: { id } });

beforeEach(() => {
  authMock.mockReset().mockResolvedValue({ ownerId: "owner-1", via: "session" });
  gateMock.mockReset().mockResolvedValue("ok");
  auditMock.mockReset();
  rateMock.mockReset().mockResolvedValue({ allowed: true });
  state.calls.length = 0;
  state.resolve = (q) => (q.options?.head ? { count: 0 } : { data: q.terminal === "await" ? [] : { id: ID, name: "Acme" } });
});

describe("who may use the supplier register", () => {
  it("needs a signed-in person on a plan that has it", async () => {
    for (const go of [() => call(listHandler, "GET"), () => one("DELETE")]) {
      authMock.mockResolvedValueOnce(null);
      expect((await go()).status).toBe(401);
      authMock.mockResolvedValueOnce({ ownerId: "owner-1", via: "api_key" });
      expect((await go()).status).toBe(403);
      gateMock.mockResolvedValueOnce("denied");
      expect(await go()).toMatchObject({ status: 403, body: { code: "plan_required" } });
      gateMock.mockResolvedValueOnce("error");
      expect((await go()).status).toBe(500);
    }
    expect(state.calls).toEqual([]);
    expect((await call(listHandler, "PUT")).status).toBe(405);
    expect((await one("GET")).status).toBe(405);
  });
});

describe("/api/suppliers", () => {
  it("lists the caller's own, and says when it isn't set up yet", async () => {
    state.resolve = () => ({ data: [{ id: ID }] });
    expect(await call(listHandler, "GET")).toEqual({ status: 200, body: { suppliers: [{ id: ID }], enabled: true } });
    expect(state.calls[0].filters).toContainEqual(["eq", "owner", "owner-1"]);
    state.resolve = () => missing;
    expect((await call(listHandler, "GET")).body).toEqual({ suppliers: [], enabled: false });
    state.resolve = () => broken;
    const res = await call(listHandler, "GET");
    expect(res.status).toBe(500);
    expect(JSON.stringify(res.body)).not.toContain("secret_col");
  });

  it("adds one for the caller, tidied up", async () => {
    const res = await call(listHandler, "POST", { body: { name: "  Acme ", service: "", reaches: ["systems", "systems"], certificates: [{ name: "ISO 27001", expiresOn: "2027-06-01" }] } });
    expect(res.status).toBe(201);
    expect(state.calls.find((c) => c.op === "insert")!.values).toEqual({ owner: "owner-1", name: "Acme", service: null, reaches: ["systems"], certificates: [{ name: "ISO 27001", expiresOn: "2027-06-01" }] });
    expect(auditMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "supplier.created", ownerId: "owner-1", resourceId: ID, metadata: { supplier: "Acme" } }));
  });

  it("refuses what it can't keep", async () => {
    const ahead = new Date(Date.now() + 3 * 86_400_000).toISOString().slice(0, 10);
    for (const bad of [{}, { name: " " }, { name: "A", reaches: ["everything"] }, { name: "A", importance: "vital" }, { name: "A", last_reviewed_on: ahead }, { name: "A", last_reviewed_on: "2027-02-30" }, { name: "A", review_every_months: 0 }, { name: "A", certificates: [{ name: "X", expiresOn: "soon" }] }, { name: "A", owner: "someone-else" }, { name: "A", reminded_on: null }])
      expect((await call(listHandler, "POST", { body: bad })).status, JSON.stringify(bad)).toBe(400);
    expect(state.calls).toEqual([]);
  });

  it("stops at the limits, and when the database won't answer", async () => {
    rateMock.mockResolvedValueOnce({ allowed: false, retryAfterSeconds: 60 });
    expect((await call(listHandler, "POST", { body: { name: "A" } })).status).toBe(429);
    state.resolve = () => ({ count: 500 });
    expect((await call(listHandler, "POST", { body: { name: "A" } })).status).toBe(409);
    state.resolve = () => missing;
    expect((await call(listHandler, "POST", { body: { name: "A" } })).status).toBe(503);
    state.resolve = () => broken;
    expect((await call(listHandler, "POST", { body: { name: "A" } })).status).toBe(500);
    state.resolve = (q) => (q.options?.head ? { count: 0 } : broken);
    expect((await call(listHandler, "POST", { body: { name: "A" } })).status).toBe(500);
    expect(auditMock).not.toHaveBeenCalled();
  });
});

describe("/api/suppliers/[id]", () => {
  it("changes only what is sent, on the caller's own supplier", async () => {
    expect((await one("PATCH", { notes: "Called them" })).status).toBe(200);
    const { values, filters } = state.calls[0];
    expect(values).toEqual({ notes: "Called them", updated_at: expect.any(String) });
    expect(filters).toEqual([["eq", "id", ID], ["eq", "owner", "owner-1"]]);
    expect(auditMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "supplier.updated", metadata: { supplier: "Acme", fields: ["notes"] } }));
  });

  it("records a review as a review", async () => {
    await one("PATCH", { last_reviewed_on: "2026-12-01" });
    expect(auditMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "supplier.reviewed", metadata: { supplier: "Acme", fields: ["last_reviewed_on"], reviewed_on: "2026-12-01" } }));
  });

  it("removes one", async () => {
    expect(await one("DELETE")).toEqual({ status: 200, body: { ok: true } });
    expect(state.calls[0]).toMatchObject({ op: "delete", filters: [["eq", "id", ID], ["eq", "owner", "owner-1"]] });
    expect(auditMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "supplier.deleted" }));
  });

  it("says when there is nothing to change, or no such supplier", async () => {
    expect((await one("PATCH", {})).status).toBe(400);
    expect((await one("PATCH", { notes: "x" }, "nope")).status).toBe(400);
    state.resolve = () => ({ data: null });
    expect((await one("PATCH", { notes: "x" })).status).toBe(404);
    expect((await one("DELETE")).status).toBe(404);
    state.resolve = () => missing;
    expect((await one("DELETE")).status).toBe(503);
    state.resolve = () => broken;
    expect((await one("DELETE")).status).toBe(500);
    expect(auditMock).not.toHaveBeenCalled();
  });
});
