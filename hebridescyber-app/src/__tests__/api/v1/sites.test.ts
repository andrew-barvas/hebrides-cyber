// /api/v1/sites: the real key check, plan limit and proof rule over an
// in-memory database.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { errorSchema, siteAddedSchema, siteListSchema } from "@/lib/apiContract/schemas";
import { expectContract } from "@/lib/apiContract/testContract";
import { mintApiKey } from "@/lib/apiKeys";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";

const m = vi.hoisted(() => ({ db: null as MemoryDb | null, rate: vi.fn(), audit: vi.fn() }));
vi.mock("@/lib/supabaseAdmin", () => {
  const client = new Proxy({}, { get: (_t, prop) => (prop === "auth" ? { getUser: async () => ({ data: { user: null }, error: { message: "no" } }) } : (m.db!.client as unknown as Record<string | symbol, unknown>)[prop]) });
  return { getSupabaseAdmin: () => client, supabaseAdmin: client };
});
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: m.rate, getClientIp: () => null }));
vi.mock("@/lib/assetRegister/store", () => ({ syncMonitoredHosts: async () => true }));
vi.mock("@/lib/audit", () => ({ logAuditEvent: m.audit }));

import handler from "@/pages/api/v1/sites";

const ME = "11111111-1111-4111-8111-111111111111";
const OTHER = "22222222-2222-4222-8222-222222222222";
const reader = mintApiKey();
const writer = mintApiKey();
const at = (days: number) => new Date(Date.now() + days * 86_400_000).toISOString();
const proof = (domain: string, over = {}) => ({ id: `v-${domain}`, owner: ME, domain, verified_at: at(-1), expires_at: at(60), ...over });
const site = (id: string, host: string, over = {}) => ({ id, owner: ME, target_url: `https://${host}`, created_at: at(-10), criticality: "high", environment: null, paused_at: null, ...over });

function seed(over: Record<string, Array<Record<string, unknown>>> = {}) {
  m.db = memoryDb({
    api_keys: [
      { id: "k1", owner: ME, key_hash: reader.key_hash, revoked_at: null, scopes: ["sites:read"] },
      { id: "k2", owner: ME, key_hash: writer.key_hash, revoked_at: null, scopes: ["sites:write"] },
    ],
    subscriptions: [{ id: "sub", owner: ME, plan: "pro", status: "active" }],
    monitored_targets: [site("t1", "shop.example.com"), site("t2", "old.example.com", { paused_at: at(-2) }), site("t9", "theirs.example.com", { owner: OTHER })],
    verifications: [proof("shop.example.com"), proof("new.example.com"), proof("lapsed.example.com", { expires_at: at(-1) })],
    ...over,
  });
}

async function call(method: RequestMethod, key: string, body?: Record<string, unknown>) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, headers: { authorization: `Bearer ${key}` }, body });
  await handler(req, res);
  return res;
}
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const json = (r: { _getJSONData: () => unknown }) => r._getJSONData() as any;
const add = (target_url: unknown) => call("POST", writer.plaintext, { target_url } as Record<string, unknown>);

beforeEach(() => {
  seed();
  m.rate.mockReset().mockResolvedValue({ allowed: true, retryAfterSeconds: 0 });
  m.audit.mockReset();
  vi.spyOn(console, "error").mockImplementation(() => {});
});

describe("GET /api/v1/sites", () => {
  it("lists the key's own sites, and whether each is proved and running", async () => {
    const res = await call("GET", reader.plaintext);
    expect(res.statusCode).toBe(200);
    expectContract(siteListSchema, json(res));
    expect(json(res).count).toBe(2);
    expect(json(res).sites.map((s: Record<string, unknown>) => [s.host, s.verified, s.paused])).toEqual([["old.example.com", false, true], ["shop.example.com", true, false]]);
    expect(res._getData()).not.toContain("theirs");
    expect(res.getHeader("cache-control")).toBe("private, no-store");
  });

  it("is an error, not an empty list or an unproved site, when either read fails", async () => {
    for (const table of ["monitored_targets", "verifications"]) {
      seed();
      m.db!.fail({ table, op: "select", message: "down" });
      expect((await call("GET", reader.plaintext)).statusCode, table).toBe(500);
    }
  });

  it("needs its own scope for each method", async () => {
    expect((await call("GET", writer.plaintext)).statusCode).toBe(403);
    expect((await call("POST", reader.plaintext, { target_url: "https://new.example.com" })).statusCode).toBe(403);
    expect(m.db!.rows("monitored_targets")).toHaveLength(3);
  });

  it("has its own rate limit, and takes no other method", async () => {
    m.rate.mockResolvedValue({ allowed: false, retryAfterSeconds: 9 });
    const res = await call("GET", reader.plaintext);
    expect([res.statusCode, res.getHeader("retry-after")]).toEqual([429, "9"]);
    expect(m.rate).toHaveBeenCalledWith(ME, "api-sites", expect.anything());
    expect((await call("DELETE", writer.plaintext)).statusCode).toBe(405);
  });
});

describe("POST /api/v1/sites", () => {
  it("starts monitoring a proved site, and says who did", async () => {
    const res = await add("https://New.example.com/");
    expect(res.statusCode).toBe(201);
    expectContract(siteAddedSchema, json(res));
    expect(json(res)).toMatchObject({ added: true, site: { host: "new.example.com", target_url: "https://new.example.com", verified: true, paused: false } });
    expect(m.audit).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "monitored_target.added", ownerId: ME, metadata: { domain: "new.example.com", via: "api" } }));
  });

  it("answers 200 with the site when it's already monitored, so a script can repeat itself", async () => {
    const res = await add("https://shop.example.com");
    expect(res.statusCode).toBe(200);
    expect(json(res)).toMatchObject({ added: false, site: { id: "t1" } });
    expect(m.audit).not.toHaveBeenCalled();
  });

  it("won't add a proved site its owner has put off limits, and says that rather than asking for proof", async () => {
    seed({ assets: [{ id: "a1", owner: ME, kind: "web_host", asset_key: "new.example.com", ownership_mark: "excluded" }] });
    const res = await add("https://new.example.com");
    expect([res.statusCode, json(res).code]).toEqual([403, "not_verified"]);
    expect(json(res).error).toMatch(/marked to leave alone/);
    expect(m.db!.rows("monitored_targets")).toHaveLength(3);
  });

  it.each(["https://stranger.example.com", "https://lapsed.example.com", "https://theirs.example.com"])("refuses %s without a current proof, and adds nothing", async (url) => {
    const res = await add(url);
    expect([res.statusCode, json(res).code]).toEqual([403, "not_verified"]);
    expectContract(errorSchema, json(res));
    expect(m.db!.rows("monitored_targets")).toHaveLength(3);
  });

  it("doesn't go over the plan's limit", async () => {
    seed({ subscriptions: [{ id: "sub", owner: ME, plan: "basic", status: "active" }] });
    const res = await add("https://new.example.com");
    expect([res.statusCode, json(res).code]).toEqual([409, "site_limit"]);
    expect(m.db!.rows("monitored_targets")).toHaveLength(3);
  });

  it("needs a plan, and leaves Lookout's scope to the onboarding call", async () => {
    seed({ subscriptions: [] });
    expect(json(await add("https://new.example.com")).code).toBe("plan_required");
    seed({ subscriptions: [{ id: "sub", owner: ME, plan: "lookout_essentials", status: "active" }] });
    const res = await add("https://new.example.com");
    expect([res.statusCode, json(res).code]).toEqual([409, "by_arrangement"]);
  });

  it.each([undefined, "", "new.example.com/x", "ftp://new.example.com", "https://new.example.com:8443", "https://new.example.com/shop", "https://new.example.com/?a=1", "https://me:pw@new.example.com", "https://localhost"])("refuses %s as an address", async (url) => {
    expect((await add(url)).statusCode).toBe(400);
    expect(m.db!.rows("monitored_targets")).toHaveLength(3);
  });

  it("says so when it can't be saved", async () => {
    m.db!.fail({ table: "monitored_targets", op: "insert", message: "secret detail" });
    const res = await add("https://new.example.com");
    expect(res.statusCode).toBe(500);
    expect(res._getData()).not.toContain("secret detail");
  });
});
