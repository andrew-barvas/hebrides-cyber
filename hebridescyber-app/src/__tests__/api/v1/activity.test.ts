// GET /api/v1/activity: an account's activity log for its own tools to collect,
// oldest first, over an in-memory database.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { activityListSchema } from "@/lib/apiContract/schemas";
import { expectContract } from "@/lib/apiContract/testContract";
import { readCursor } from "@/lib/activityLog";
import { mintApiKey } from "@/lib/apiKeys";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";

const m = vi.hoisted(() => ({ db: null as MemoryDb | null, rate: vi.fn() }));
vi.mock("@/lib/supabaseAdmin", () => {
  const client = new Proxy({}, { get: (_t, prop) => (prop === "auth" ? { getUser: async () => ({ data: { user: null }, error: { message: "no" } }) } : (m.db!.client as unknown as Record<string | symbol, unknown>)[prop]) });
  return { getSupabaseAdmin: () => client, supabaseAdmin: client };
});
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: m.rate, getClientIp: () => null }));

import handler from "@/pages/api/v1/activity";

const ME = "11111111-1111-4111-8111-111111111111";
const OTHER = "22222222-2222-4222-8222-222222222222";
const STAFF = "55555555-5555-4555-8555-555555555555";
const key = mintApiKey();
const ago = (minutes: number) => new Date(Date.now() - minutes * 60_000).toISOString();
let n = 0;
const event = (minutes: number, over: Record<string, unknown> = {}) => {
  n += 1;
  return { id: `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`, owner: ME, actor: ME, actor_email: "me@example.test", action: "api_key.created", resource_type: "api_key", resource_id: `r${n}`, metadata: null, created_at: ago(minutes), ...over };
};

function seed(events: Array<Record<string, unknown>>, scopes = ["activity:read"]) {
  m.db = memoryDb({
    api_keys: [{ id: "k1", owner: ME, key_hash: key.key_hash, revoked_at: null, scopes }],
    users: [{ id: ME, is_admin: false }, { id: STAFF, is_admin: true }],
    audit_logs: events,
  });
}
async function call(query: Record<string, string> = {}, method: RequestMethod = "GET") {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query, headers: { authorization: `Bearer ${key.plaintext}` } });
  await handler(req, res);
  return res;
}
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const json = (r: { _getJSONData: () => unknown }) => r._getJSONData() as any;
const ids = (r: { _getJSONData: () => unknown }) => json(r).events.map((e: { resource_id: string }) => e.resource_id);

beforeEach(() => {
  n = 0;
  // Reading is always within the limit; the once-an-hour note of it is off unless a test turns it on.
  m.rate.mockReset().mockImplementation(async (_o: string, name: string) => ({ allowed: name !== "api-activity-noted", retryAfterSeconds: 7 }));
  vi.spyOn(console, "error").mockImplementation(() => {});
});

describe("GET /api/v1/activity", () => {
  it("gives this account's events oldest first, in the activity page's words", async () => {
    seed([event(10), event(30, { actor: STAFF, actor_email: "engineer@example.test" }), event(20, { owner: OTHER }), event(20, { owner: null })]);
    const res = await call();
    expect(res.statusCode).toBe(200);
    expectContract(activityListSchema, json(res));
    expect(ids(res)).toEqual(["r2", "r1"]);
    expect(json(res).events[1]).toMatchObject({ action: "api_key.created", area: "keys", who: "me@example.test", what: expect.any(String) });
    // Our own staff aren't named to a customer.
    expect(json(res).events[0]).toMatchObject({ actor: null, actor_email: null, who: "Hebrides Cyber" });
    expect(res._getData()).not.toContain("engineer@example.test");
    expect(res.getHeader("Cache-Control")).toBe("private, no-store");
  });

  it("carries on from the last event, each one once, however many share a moment", async () => {
    const same = ago(40);
    seed(Array.from({ length: 11 }, (_, i) => event(60 - i, i % 2 ? { created_at: same } : {})));
    const seen: string[] = [];
    let cursor: string | undefined;
    for (let page = 0; page < 10; page++) {
      const res = await call({ limit: "3", ...(cursor ? { cursor } : {}) });
      seen.push(...ids(res));
      cursor = json(res).next_cursor;
      if (!json(res).has_more) break;
    }
    expect(seen).toHaveLength(11);
    expect(new Set(seen).size).toBe(11);

    // Nothing new: the same place again. Something new: only that.
    const quiet = await call({ cursor: cursor! });
    expect(json(quiet)).toMatchObject({ events: [], next_cursor: cursor, has_more: false });
    m.db!.tables.audit_logs.push(event(5, { resource_id: "new" }));
    expect(ids(await call({ cursor: cursor! }))).toEqual(["new"]);
  });

  it("holds back the last minute, so an event still being written is never passed over", async () => {
    seed([event(5, { resource_id: "settled" }), event(0.2, { resource_id: "too-new" })]);
    const first = await call();
    expect(ids(first)).toEqual(["settled"]);
    expect(json(first).has_more).toBe(false);
  });

  it("leaves out what the activity page hides, and its cursor gives no hint of it", async () => {
    const hidden = event(3, { action: "phishing_campaign.scheduled", resource_id: "secret" });
    seed([event(10), hidden]);
    const res = await call();
    expect(ids(res)).toEqual(["r2"]);
    expect(readCursor(json(res).next_cursor)?.id).not.toBe(hidden.id);
    expect(json(res).has_more).toBe(false);

    seed([hidden]);
    expect(json(await call())).toEqual({ events: [], next_cursor: null, has_more: false });
  });

  it("starts 30 days back unless told where, and can keep to one area", async () => {
    const day = 24 * 60;
    seed([event(40 * day, { resource_id: "old" }), event(2 * day, { resource_id: "team", action: "team.invite_cancelled" }), event(day, { resource_id: "key" })]);
    expect(ids(await call())).toEqual(["team", "key"]);
    expect(ids(await call({ from: ago(50 * day) }))).toEqual(["old", "team", "key"]);
    expect(ids(await call({ area: "team" }))).toEqual(["team"]);
  });

  it("refuses what it can't follow, and never ignores it", async () => {
    seed([event(10)]);
    const cursor = json(await call()).next_cursor;
    const refused: Array<Record<string, string>> = [{ cursor: "made-up" }, { area: "nope" }, { limit: "0" }, { limit: "501" }, { limit: "ten" }, { from: "yesterday" }, { from: ago(400 * 24 * 60) }, { from: ago(-60) }, { from: ago(50), cursor }];
    for (const query of refused) {
      const res = await call(query);
      expect([res.statusCode, typeof json(res).error], JSON.stringify(query)).toEqual([400, "string"]);
    }
  });

  it("needs its own permission: every other one together isn't enough", async () => {
    seed([event(10)], ["summary:read", "scans:read", "scans:write", "findings:read", "sites:read", "threats:read", "assistant:read"]);
    const res = await call();
    expect([res.statusCode, json(res).code]).toEqual([403, "insufficient_scope"]);
  });

  it("is an error, never an empty log, when events or people can't be read", async () => {
    for (const table of ["audit_logs", "users"]) {
      seed([event(10, { actor: STAFF })]);
      m.db!.fail({ table, op: "select", message: "down" });
      const res = await call();
      expect(res.statusCode, table).toBe(500);
      expect(json(res).events).toBeUndefined();
    }
  });

  it("says when to come back once the limit is reached", async () => {
    seed([event(10)]);
    m.rate.mockResolvedValue({ allowed: false, retryAfterSeconds: 7 });
    const res = await call();
    expect([res.statusCode, res.getHeader("Retry-After"), json(res).retry_after_seconds]).toEqual([429, "7", 7]);
  });

  it("notes the start of a collection in the log itself, at most once an hour, and not each visit after", async () => {
    seed([event(10)]);
    m.rate.mockResolvedValue({ allowed: true, retryAfterSeconds: 0 });
    const noted = () => m.db!.tables.audit_logs.filter((r) => r.action === "audit_log.exported");
    const { next_cursor } = json(await call());
    expect(noted()).toEqual([expect.objectContaining({ owner: ME, metadata: expect.objectContaining({ format: "api" }) })]);
    await call({ cursor: next_cursor });
    expect(noted()).toHaveLength(1);
    expect(m.rate).toHaveBeenCalledWith(ME, "api-activity-noted", { max: 1, windowSeconds: 3600 });
  });

  it("only reads", async () => {
    seed([]);
    expect((await call({}, "POST")).statusCode).toBe(405);
    expect((await call({}, "DELETE")).statusCode).toBe(405);
  });
});
