// /api/webhooks over an in-memory database: the events a webhook subscribes
// to (migration 094, docs/API.md "Events"), Threat Watch events on Pro and up,
// list, create and remove.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";

const { holder, authMock } = vi.hoisted(() => ({ holder: { db: null as MemoryDb | null }, authMock: vi.fn() }));

vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: authMock,
  supabaseAdmin: new Proxy({}, { get: (_t, prop) => (holder.db!.client as unknown as Record<string | symbol, unknown>)[prop] }),
}));
vi.mock("@/lib/ownership", () => ({ validateNoSsrf: vi.fn(async () => {}) }));
vi.mock("@sentry/nextjs", () => ({ captureMessage: vi.fn(), captureException: vi.fn() }));

import handler from "@/pages/api/webhooks";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const json = (r: { _getJSONData: () => unknown }) => r._getJSONData() as any;

const OWNER = "11111111-1111-4111-8111-111111111111";
const OTHER = "22222222-2222-4222-8222-222222222222";
const HOOK = "aaaaaaaa-1111-4111-8111-111111111111";
const THEIRS = "aaaaaaaa-2222-4222-8222-222222222222";

function seed(plan: string) {
  holder.db = memoryDb({
    subscriptions: [{ owner: OWNER, plan, status: "active" }],
    users: [{ id: OWNER, is_admin: false }],
    webhooks: [
      { id: HOOK, owner: OWNER, name: "SOC", url: "https://hooks.example.test/a", secret: "whsec_a", events: ["scan.completed"], failure_count: 0, created_at: "2026-12-01T00:00:00Z" },
      { id: THEIRS, owner: OTHER, name: null, url: "https://hooks.example.test/b", secret: "whsec_b", events: ["scan.completed"], failure_count: 0, created_at: "2026-12-01T00:00:00Z" },
    ],
    audit_logs: [],
  });
}

beforeEach(() => {
  seed("pro");
  authMock.mockResolvedValue({ ownerId: OWNER, via: "session" });
});

async function call(method: RequestMethod, body?: unknown) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body: body as Record<string, unknown> });
  await handler(req, res);
  return res;
}

describe("/api/webhooks events", () => {
  it("lists the caller's webhooks with their events, never the secret", async () => {
    const res = await call("GET");
    const hooks = json(res).webhooks as Array<Record<string, unknown>>;
    expect(hooks.map((h) => [h.id, h.events])).toEqual([[HOOK, ["scan.completed"]]]);
    expect(JSON.stringify(hooks)).not.toContain("whsec_");
  });

  it("creates a webhook for scan.completed by default, or the events chosen", async () => {
    const plain = await call("POST", { url: "https://hooks.example.test/new" });
    expect(plain._getStatusCode()).toBe(201);
    expect(json(plain)).toMatchObject({ events: ["scan.completed"], secret: expect.stringMatching(/^whsec_/) });
    const threats = await call("POST", { url: "https://hooks.example.test/threats", name: " SOC ", events: ["threat.exposure.opened", "threat.exposure.opened", "threat.exposure.resolved"] });
    expect(json(threats)).toMatchObject({ name: "SOC", events: ["threat.exposure.opened", "threat.exposure.resolved"] });
    expect(holder.db!.rows("audit_logs").map((r) => [r.action, r.owner])).toEqual([["webhook.created", OWNER], ["webhook.created", OWNER]]);
  });

  it("changes a webhook's events and audits it", async () => {
    const res = await call("PATCH", { id: HOOK, events: ["scan.completed", "threat.exposure.changed"] });
    expect(json(res)).toEqual({ id: HOOK, events: ["scan.completed", "threat.exposure.changed"] });
    expect(holder.db!.rows("audit_logs")[0]).toMatchObject({ action: "webhook.events_changed", owner: OWNER });
    expect((await call("PATCH", { id: THEIRS, events: ["scan.completed"] }))._getStatusCode()).toBe(404);
    expect((await call("PATCH", { id: HOOK, events: ["scan.deleted"] }))._getStatusCode()).toBe(400);
    expect((await call("PATCH", { id: HOOK, events: [] }))._getStatusCode()).toBe(400);
  });

  it("keeps Threat Watch events to Pro and up", async () => {
    seed("basic");
    const create = await call("POST", { url: "https://hooks.example.test/x", events: ["threat.exposure.opened"] });
    expect([create._getStatusCode(), json(create).code]).toEqual([403, "plan_required"]);
    const change = await call("PATCH", { id: HOOK, events: ["threat.exposure.opened"] });
    expect(change._getStatusCode()).toBe(403);
    // scan.completed stays available.
    expect((await call("PATCH", { id: HOOK, events: ["scan.completed"] }))._getStatusCode()).toBe(200);
  });

  it("refuses plain http, and removes a webhook with an audit", async () => {
    expect((await call("POST", { url: "http://hooks.example.test/x" }))._getStatusCode()).toBe(400);
    expect((await call("DELETE", { id: HOOK }))._getStatusCode()).toBe(200);
    expect(holder.db!.rows("webhooks").map((h) => h.id)).toEqual([THEIRS]);
    expect(holder.db!.rows("audit_logs")[0]).toMatchObject({ action: "webhook.removed", owner: OWNER });
  });

  it("answers a fixed 500 on a write error", async () => {
    holder.db!.fail({ table: "webhooks", op: "update", message: "update exploded" });
    const res = await call("PATCH", { id: HOOK, events: ["scan.completed"] });
    expect(res._getStatusCode()).toBe(500);
    expect(JSON.stringify(json(res))).not.toContain("exploded");
  });
});
