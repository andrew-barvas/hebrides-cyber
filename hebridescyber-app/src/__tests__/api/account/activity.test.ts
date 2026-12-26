// GET /api/account/activity: the page's list, one screen at a time.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";

const { holder, authMock, limitMock } = vi.hoisted(() => ({ holder: { db: null as MemoryDb | null }, authMock: vi.fn(), limitMock: vi.fn() }));
vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: authMock,
  supabaseAdmin: new Proxy({}, { get: (_t, prop) => (holder.db!.client as unknown as Record<string | symbol, unknown>)[prop] }),
}));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: limitMock }));
vi.mock("@sentry/nextjs", () => ({ captureMessage: vi.fn(), captureException: vi.fn() }));
import handler from "@/pages/api/account/activity";

const OWNER = "11111111-1111-4111-8111-111111111111";
const MEMBER = "33333333-3333-4333-8333-333333333333";

async function call(query: Record<string, string> = {}, method: "GET" | "POST" = "GET") {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query });
  await handler(req, res);
  return res;
}

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const json = (r: { _getJSONData: () => unknown }) => r._getJSONData() as any;

beforeEach(() => {
  holder.db = memoryDb({
    audit_logs: Array.from({ length: 60 }, (_, i) => ({ id: `00000000-0000-4000-8000-${String(i).padStart(12, "0")}`, owner: OWNER, actor: OWNER, actor_email: "o@example.test", action: i % 2 ? "api_key.created" : "team.invite_created", resource_type: null, resource_id: null, metadata: null, created_at: new Date(Date.now() - (i + 1) * 60_000).toISOString() })),
    teams: [{ id: "t", owner_id: OWNER }],
    team_members: [{ team_id: "t", user_id: MEMBER, role: "auditor" }],
    users: [],
    audit_log_check: [{ only_row: true, checked_at: "2026-12-26T04:00:00Z", ok: true, explained: 0 }],
  });
  authMock.mockResolvedValue({ ownerId: OWNER, via: "session" });
  limitMock.mockResolvedValue({ allowed: true });
});

describe("GET /api/account/activity", () => {
  it("gives a screen of events and a way to the rest, and records nothing about looking", async () => {
    const first = json(await call());
    expect(first.events).toHaveLength(50);
    const rest = json(await call({ cursor: first.next_cursor }));
    expect(rest.events).toHaveLength(10);
    expect(rest.next_cursor).toBeNull();
    expect(holder.db!.rows("audit_logs")).toHaveLength(60);
  });

  it("says what the last check of the log found, once", async () => {
    const first = json(await call());
    expect(first.check).toEqual({ checked_at: "2026-12-26T04:00:00Z", ok: true, explained: 0 });
    expect(json(await call({ cursor: first.next_cursor }))).not.toHaveProperty("check");
    holder.db!.rows("audit_log_check").length = 0;
    expect(json(await call()).check).toBeNull();
  });

  it("narrows to one area", async () => {
    const { events } = json(await call({ area: "team" }));
    expect(events).toHaveLength(30);
  });

  it("is for the owner, and the team's admins and auditors", async () => {
    authMock.mockResolvedValue({ ownerId: MEMBER, via: "session" });
    expect((await call({ account: OWNER }))._getStatusCode()).toBe(200);
    holder.db!.rows("team_members")[0].role = "developer";
    expect((await call({ account: OWNER }))._getStatusCode()).toBe(404);
  });

  it("refuses API keys, wrong methods, bad input and too many requests", async () => {
    expect((await call({}, "POST"))._getStatusCode()).toBe(405);
    expect((await call({ area: "phishing" }))._getStatusCode()).toBe(400);
    expect((await call({ cursor: "x" }))._getStatusCode()).toBe(400);
    expect((await call({ account: "x" }))._getStatusCode()).toBe(400);
    limitMock.mockResolvedValue({ allowed: false, retryAfterSeconds: 9 });
    expect((await call())._getStatusCode()).toBe(429);
    authMock.mockResolvedValue({ ownerId: OWNER, via: "key" });
    expect((await call())._getStatusCode()).toBe(403);
    authMock.mockResolvedValue(null);
    expect((await call())._getStatusCode()).toBe(401);
  });

  it("answers an error, not an empty log, when the log or the team can't be read", async () => {
    holder.db!.fail({ table: "audit_logs", op: "select", message: "secret detail" });
    const res = await call();
    expect(res._getStatusCode()).toBe(500);
    expect(res._getData()).not.toContain("secret detail");
    authMock.mockResolvedValue({ ownerId: MEMBER, via: "session" });
    holder.db!.fail({ table: "teams", op: "select", message: "down" });
    expect((await call({ account: OWNER }))._getStatusCode()).toBe(500);
  });
});
