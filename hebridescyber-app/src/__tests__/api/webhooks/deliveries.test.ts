// /api/webhooks/deliveries (docs/THREAT-WATCH.md §7.3): the caller's own
// deliveries, and Redeliver, over an in-memory database.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";

const { holder, authMock, rateMock } = vi.hoisted(() => ({
  holder: { db: null as MemoryDb | null },
  authMock: vi.fn(),
  rateMock: vi.fn(),
}));

vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: authMock,
  supabaseAdmin: new Proxy({}, { get: (_t, prop) => (holder.db!.client as unknown as Record<string | symbol, unknown>)[prop] }),
}));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: rateMock }));
vi.mock("@sentry/nextjs", () => ({ captureMessage: vi.fn(), captureException: vi.fn() }));

import handler from "@/pages/api/webhooks/deliveries";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const json = (r: { _getJSONData: () => unknown }) => r._getJSONData() as any;

const OWNER = "11111111-1111-4111-8111-111111111111";
const OTHER = "22222222-2222-4222-8222-222222222222";
const WH = "aaaaaaaa-1111-4111-8111-111111111111";
const D_DEAD = "dddddddd-1111-4111-8111-111111111111";
const D_OK = "dddddddd-2222-4222-8222-222222222222";
const D_BUSY = "dddddddd-3333-4333-8333-333333333333";
const D_THEIRS = "dddddddd-4444-4444-8444-444444444444";
const recent = new Date(Date.now() - 60 * 60 * 1000).toISOString();
const old = new Date(Date.now() - 40 * 24 * 60 * 60 * 1000).toISOString();

beforeEach(() => {
  holder.db = memoryDb({
    webhook_deliveries: [
      { id: D_DEAD, owner: OWNER, webhook_id: WH, event_id: "evt_dead00000000", event_type: "threat.exposure.opened", status: "dead", attempt: 6, response_code: 500, error: "HTTP 500", created_at: recent },
      { id: D_OK, owner: OWNER, webhook_id: WH, event_id: "evt_ok0000000000", event_type: "threat.exposure.changed", status: "succeeded", attempt: 1, response_code: 200, created_at: recent },
      { id: D_BUSY, owner: OWNER, webhook_id: WH, event_id: "evt_busy00000000", event_type: "threat.exposure.changed", status: "delivering", attempt: 1, created_at: recent },
      { id: "old", owner: OWNER, webhook_id: WH, event_id: "evt_old000000000", event_type: "threat.exposure.opened", status: "dead", attempt: 6, created_at: old },
      { id: D_THEIRS, owner: OTHER, webhook_id: "other-hook", event_id: "evt_theirs000000", event_type: "threat.exposure.opened", status: "dead", attempt: 6, created_at: recent },
    ],
    audit_logs: [],
  });
  authMock.mockResolvedValue({ ownerId: OWNER, via: "session" });
  rateMock.mockResolvedValue({ allowed: true, retryAfterSeconds: 0 });
});

async function call(method: RequestMethod, opts: { query?: Record<string, string>; body?: unknown } = {}) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query: opts.query, body: opts.body as Record<string, unknown> });
  await handler(req, res);
  return res;
}

describe("GET /api/webhooks/deliveries", () => {
  it("lists only the caller's deliveries from the last 30 days", async () => {
    const res = await call("GET");
    expect(res._getStatusCode()).toBe(200);
    expect((json(res).deliveries as Array<{ id: string }>).map((d) => d.id).sort()).toEqual([D_DEAD, D_OK, D_BUSY].sort());
  });

  it("filters by webhook and status, and checks both", async () => {
    const res = await call("GET", { query: { webhook_id: WH, status: "dead" } });
    expect((json(res).deliveries as Array<{ id: string }>).map((d) => d.id)).toEqual([D_DEAD]);
    expect((await call("GET", { query: { webhook_id: "nope" } }))._getStatusCode()).toBe(400);
    expect((await call("GET", { query: { status: "lost" } }))._getStatusCode()).toBe(400);
  });

  it("answers a fixed 500 on a read error", async () => {
    holder.db!.fail({ table: "webhook_deliveries", op: "select", message: "relation exploded" });
    const res = await call("GET");
    expect(res._getStatusCode()).toBe(500);
    expect(JSON.stringify(json(res))).not.toContain("exploded");
  });
});

describe("POST /api/webhooks/deliveries", () => {
  it("puts a failed delivery back in the queue and audits it", async () => {
    const res = await call("POST", { body: { id: D_DEAD } });
    expect(res._getStatusCode()).toBe(202);
    const row = holder.db!.rows("webhook_deliveries").find((r) => r.id === D_DEAD)!;
    expect(row).toMatchObject({ status: "pending", attempt: 0, event_id: "evt_dead00000000" });
    expect(holder.db!.rows("audit_logs")).toEqual([expect.objectContaining({ action: "webhook_delivery.redelivered", owner: OWNER, resource_id: D_DEAD })]);
  });

  it("refuses another account's delivery, one being sent, a bad id, and too many", async () => {
    expect((await call("POST", { body: { id: D_THEIRS } }))._getStatusCode()).toBe(404);
    expect((await call("POST", { body: { id: D_BUSY } }))._getStatusCode()).toBe(409);
    expect((await call("POST", { body: { id: "x" } }))._getStatusCode()).toBe(400);
    rateMock.mockResolvedValue({ allowed: false, retryAfterSeconds: 60 });
    const limited = await call("POST", { body: { id: D_OK } });
    expect(limited._getStatusCode()).toBe(429);
    expect(limited._getHeaders()["retry-after"]).toBe("60");
    expect(holder.db!.rows("webhook_deliveries").find((r) => r.id === D_THEIRS)!.status).toBe("dead");
  });

  it("answers a fixed 500 when the redeliver write fails", async () => {
    holder.db!.fail({ table: "webhook_deliveries", op: "update", message: "write exploded" });
    const res = await call("POST", { body: { id: D_OK } });
    expect(res._getStatusCode()).toBe(500);
    expect(JSON.stringify(json(res))).not.toContain("exploded");
  });
});

describe("/api/webhooks/deliveries access", () => {
  it("needs a session, and GET or POST", async () => {
    authMock.mockResolvedValue(null);
    expect((await call("GET"))._getStatusCode()).toBe(401);
    authMock.mockResolvedValue({ ownerId: OWNER, via: "key" });
    expect((await call("GET"))._getStatusCode()).toBe(403);
    authMock.mockResolvedValue({ ownerId: OWNER, via: "session" });
    expect((await call("DELETE"))._getStatusCode()).toBe(405);
  });
});
