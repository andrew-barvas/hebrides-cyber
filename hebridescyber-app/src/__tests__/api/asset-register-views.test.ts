import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";

const h = vi.hoisted(() => ({ caller: vi.fn(), gate: vi.fn(), rate: vi.fn(), db: { current: null as unknown } }));
vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: h.caller,
  supabaseAdmin: new Proxy({}, { get: (_t, k) => (h.db.current as Record<PropertyKey, unknown>)[k] }),
}));
vi.mock("@/lib/planAccess", async (orig) => ({ ...(await orig<typeof import("@/lib/planAccess")>()), planGate: h.gate }));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: h.rate }));

import index from "@/pages/api/asset-register/views/index";
import one from "@/pages/api/asset-register/views/[id]";

const OWNER = "00000001-0000-4000-8000-000000000000";
const MEMBER = "00000002-0000-4000-8000-000000000000";
const STRANGER = "00000003-0000-4000-8000-000000000000";
const VIEW_ID = "0000000a-0000-4000-8000-000000000000";
const view = { name: "Live", filters: { environment: "production" }, columns: ["kind"] };
let db: MemoryDb;
beforeEach(() => {
  process.env.ASSET_REGISTER_ENABLED = "true";
  h.gate.mockResolvedValue("ok");
  h.rate.mockResolvedValue({ allowed: true, retryAfterSeconds: 0 });
  db = memoryDb({ teams: [{ id: "t1", owner_id: OWNER }], team_members: [{ team_id: "t1", user_id: MEMBER, role: "member" }], saved_views: [], audit_logs: [] });
  h.db.current = db.client;
});
afterEach(() => {
  delete process.env.ASSET_REGISTER_ENABLED;
});
const call = async (as: string | null, method: string, over: { id?: string; account?: string; body?: unknown; via?: string } = {}) => {
  h.caller.mockResolvedValue(as ? { ownerId: as, via: over.via ?? "session" } : null);
  const query = { ...(over.id ? { id: over.id } : {}), ...(over.account ? { account: over.account } : {}) };
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method: method as "GET", query, body: over.body as never });
  await (over.id ? one : index)(req, res);
  return { status: res._getStatusCode(), body: JSON.parse(res._getData() || "{}") };
};
/** A view with a real id, so a refusal is about who's asking. */
const saveOne = async () => {
  expect((await call(OWNER, "POST", { body: view })).status).toBe(201);
  db.rows("saved_views")[0].id = VIEW_ID;
  return VIEW_ID;
};

describe("/api/asset-register/views", () => {
  it("saves, lists, renames and deletes", async () => {
    const id = await saveOne();
    expect((await call(OWNER, "GET")).body.views).toMatchObject([{ name: "Live", columns: ["kind"], filters: { environment: "production" } }]);
    expect(await call(OWNER, "PATCH", { id, body: { name: "In use" } })).toMatchObject({ status: 200, body: { view: { name: "In use" } } });
    expect((await call(OWNER, "DELETE", { id })).status).toBe(200);
    expect(db.rows("saved_views")).toEqual([]);
  });

  it("a read-only team member keeps their own on the account, and shares nothing", async () => {
    expect((await call(MEMBER, "POST", { account: OWNER, body: view })).status).toBe(201);
    expect((await call(MEMBER, "POST", { account: OWNER, body: { ...view, name: "Ours", shared: true } })).status).toBe(403);
    expect((await call(OWNER, "GET")).body.views).toEqual([]);
  });

  it("strangers, API keys and the signed out get nothing", async () => {
    const id = await saveOne();
    expect((await call(STRANGER, "GET", { account: OWNER })).status).toBe(404);
    expect((await call(STRANGER, "PATCH", { id, body: { name: "Mine" } })).status).toBe(404);
    expect((await call(STRANGER, "DELETE", { id })).status).toBe(404);
    expect((await call(OWNER, "GET", { via: "api_key" })).status).toBe(403);
    expect((await call(null, "GET")).status).toBe(401);
    expect(db.rows("saved_views")).toMatchObject([{ name: "Live" }]);
  });

  it("follows the register: hidden while it's off, paid plans only, limited", async () => {
    const id = await saveOne();
    h.rate.mockResolvedValue({ allowed: false, retryAfterSeconds: 9 });
    expect((await call(OWNER, "GET")).status).toBe(429);
    h.rate.mockResolvedValue({ allowed: true, retryAfterSeconds: 0 });
    h.gate.mockResolvedValue("denied");
    expect((await call(OWNER, "GET")).status).toBe(403);
    h.gate.mockResolvedValue("ok");
    delete process.env.ASSET_REGISTER_ENABLED;
    expect((await call(OWNER, "GET")).status).toBe(404);
    expect((await call(OWNER, "DELETE", { id })).status).toBe(404);
    expect(db.rows("saved_views")).toHaveLength(1);
  });

  it("refuses bad input", async () => {
    expect((await call(OWNER, "POST", { body: { ...view, filters: { environment: "moon" } } })).status).toBe(400);
    expect((await call(OWNER, "PATCH", { id: "nope", body: { name: "x" } })).status).toBe(404);
    expect((await call(OWNER, "PUT")).status).toBe(405);
    expect((await call(OWNER, "GET", { id: VIEW_ID })).status).toBe(405);
  });
});
