// @vitest-environment node
// GET /api/threats/alert-history, over an in-memory database.
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";

const { holder, authMock } = vi.hoisted(() => ({ holder: { db: null as MemoryDb | null }, authMock: vi.fn() }));
vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: authMock,
  supabaseAdmin: new Proxy({}, { get: (_t, prop) => (holder.db!.client as unknown as Record<string | symbol, unknown>)[prop] }),
}));
vi.mock("@sentry/nextjs", () => ({ captureMessage: vi.fn(), captureException: vi.fn() }));
import handler from "@/pages/api/threats/alert-history";

const sent = (owner: string, threat: string) => ({ owner, action: "threat_alert.sent", created_at: new Date().toISOString(), metadata: { threat, route: "exposed", exposure_ids: ["e"], channels: ["email"] } });
const seed = (plan: string) => {
  holder.db = memoryDb({
    subscriptions: [{ owner: "me", plan, status: "active" }],
    users: [{ id: "me", email: "me@example.test", is_admin: false }],
    threats: [{ id: "t1", slug: "mine", name: "Mine" }],
    threat_alerts: [],
    audit_logs: [sent("me", "mine"), sent("someone-else", "theirs")],
  });
};
async function call(method: RequestMethod = "GET") {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query: { account: "someone-else" } });
  await handler(req, res);
  return res;
}

beforeEach(() => {
  vi.stubEnv("THREAT_WATCH_ENABLED", "true");
  seed("basic");
  authMock.mockResolvedValue({ ownerId: "me", via: "session" });
});
afterEach(() => {
  vi.unstubAllEnvs();
});

it("gives the caller's own history, whatever account they ask for", async () => {
  const res = await call();
  expect(res._getStatusCode()).toBe(200);
  expect(res._getJSONData()).toMatchObject({ days: 90, entries: [{ threat: { slug: "mine", name: "Mine" }, state: "sent" }] });
  expect(res._getData()).not.toContain("theirs");
});

it("is for signed-in paying accounts, while Threat Watch is on", async () => {
  expect((await call("POST"))._getStatusCode()).toBe(405);
  authMock.mockResolvedValue(null);
  expect((await call())._getStatusCode()).toBe(401);
  authMock.mockResolvedValue({ ownerId: "me", via: "api_key" });
  expect((await call())._getStatusCode()).toBe(403);
  authMock.mockResolvedValue({ ownerId: "me", via: "session" });
  holder.db!.tables.subscriptions = [];
  expect((await call())._getStatusCode()).toBe(403);
  vi.stubEnv("THREAT_WATCH_ENABLED", "false");
  expect((await call())._getStatusCode()).toBe(404);
});

it("answers 500 without the database's words when the log can't be read", async () => {
  holder.db!.fail({ table: "audit_logs", op: "select", message: "secret detail" });
  const res = await call();
  expect(res._getStatusCode()).toBe(500);
  expect(res._getData()).not.toContain("secret detail");
});
