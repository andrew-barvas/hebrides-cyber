// POST /api/v1/scans with an Idempotency-Key, over an in-memory database and
// with the real API-key checks: a retry never starts a second scan.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { scanQueuedSchema } from "@/lib/apiContract/schemas";
import { expectContract } from "@/lib/apiContract/testContract";
import { mintApiKey } from "@/lib/apiKeys";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";

const m = vi.hoisted(() => ({ db: null as MemoryDb | null, rateLimit: vi.fn(), freeTier: vi.fn(), trigger: vi.fn() }));
vi.mock("@/lib/supabaseAdmin", () => {
  const client = new Proxy({}, { get: (_t, prop) => (m.db!.client as unknown as Record<string | symbol, unknown>)[prop] });
  return { getSupabaseAdmin: () => client, supabaseAdmin: client };
});
vi.mock("@/lib/ownership", () => ({ validateNoSsrf: async () => {}, isDomainVerified: async () => true, hostnameFromUrl: (u: string) => new URL(u).hostname }));
vi.mock("@/lib/rateLimit", async (orig) => ({ ...(await orig<typeof import("@/lib/rateLimit")>()), checkRateLimit: m.rateLimit }));
vi.mock("@/lib/freeTier", () => ({ isFreeTierExhausted: m.freeTier, FREE_TIER_EXHAUSTED_MESSAGE: "used" }));
vi.mock("@/lib/onDemandScanTrigger", () => ({ triggerOnDemandWorkflow: m.trigger }));

import handler from "@/pages/api/v1/scans";

const mine = mintApiKey();
const theirs = mintApiKey();
const TARGET = "https://shop.example.com";
type Json = { scan_id?: string; code?: string; error?: string };

async function post(opts: { idem?: string; target?: string; key?: string } = {}) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({
    method: "POST",
    body: { target_url: opts.target ?? TARGET },
    headers: { authorization: `Bearer ${opts.key ?? mine.plaintext}`, ...(opts.idem === undefined ? {} : { "idempotency-key": opts.idem }) },
  });
  await handler(req, res);
  return { status: res.statusCode, body: res._getJSONData() as Json, replayed: res.getHeader("Idempotency-Replayed") };
}
const scans = () => m.db!.rows("scans");
/** The first scan ends, so the check for one still running no longer catches a retry. */
const finishScans = () => scans().forEach((s) => Object.assign(s, { status: "completed" }));

beforeEach(() => {
  m.db = memoryDb({
    api_keys: [
      { id: "k1", owner: "owner-1", key_hash: mine.key_hash, revoked_at: null, scopes: ["scans:write"] },
      { id: "k2", owner: "owner-2", key_hash: theirs.key_hash, revoked_at: null, scopes: ["scans:write"] },
    ],
  });
  m.db.setNow(new Date().toISOString());
  m.rateLimit.mockReset().mockResolvedValue({ allowed: true });
  m.freeTier.mockReset().mockResolvedValue(false);
  m.trigger.mockReset().mockResolvedValue(undefined);
  vi.spyOn(console, "error").mockImplementation(() => {});
});

describe("POST /api/v1/scans with an Idempotency-Key", () => {
  it("replays the first answer once the scan has finished, where no key starts another", async () => {
    const first = await post({ idem: "a" });
    finishScans();
    const retry = await post({ idem: "a" });
    expect([retry.status, retry.body, retry.replayed]).toEqual([202, first.body, "true"]);
    expectContract(scanQueuedSchema, retry.body);
    expect(scans()).toHaveLength(1);
    expect(m.trigger).toHaveBeenCalledTimes(1);

    expect((await post()).replayed).toBeUndefined();
    expect(scans()).toHaveLength(2);
  });

  it("replays an answer about a scan that was already under way in full", async () => {
    await post();
    const first = await post({ idem: "a" });
    expect(first.body).toMatchObject({ deduped: true });
    finishScans();
    expect((await post({ idem: "a" })).body).toEqual(first.body);
  });

  it("replays the scan that used up the free ones, and still refuses a new one", async () => {
    const first = await post({ idem: "a" });
    finishScans();
    m.freeTier.mockResolvedValue(true);
    const retry = await post({ idem: "a" });
    expect([retry.status, retry.body, retry.replayed]).toEqual([202, first.body, "true"]);
    expect((await post({ idem: "b" })).status).toBe(402);
    expect(scans()).toHaveLength(1);
  });

  it("starts one scan for two simultaneous requests", async () => {
    const both = await Promise.all([post({ idem: "a" }), post({ idem: "a" })]);
    expect(both.map((r) => r.status).sort()).toEqual([202, 409]);
    expect(scans()).toHaveLength(1);
    expect(m.db!.rows("scan_jobs")).toHaveLength(1);
  });

  it("422s when the key comes back with another target", async () => {
    await post({ idem: "a" });
    const other = await post({ idem: "a", target: "https://other.example.com" });
    expect([other.status, other.body.code]).toEqual([422, "idempotency_key_reused"]);
    expect(scans()).toHaveLength(1);
  });

  it("never shows one account another's answer", async () => {
    const first = await post({ idem: "a" });
    const other = await post({ idem: "a", key: theirs.plaintext });
    expect([other.status, other.replayed]).toEqual([202, undefined]);
    expect(other.body.scan_id).not.toBe(first.body.scan_id);
    expect(scans().map((s) => s.owner)).toEqual(["owner-1", "owner-2"]);
  });

  it("lets a retry work after a failure", async () => {
    m.db!.fail({ table: "scan_jobs", op: "insert", message: "down", once: true });
    expect((await post({ idem: "a" })).status).toBe(500);
    const retry = await post({ idem: "a" });
    expect([retry.status, retry.replayed]).toEqual([202, undefined]);
  });

  it("refuses rather than risk a second scan when keys can't be checked", async () => {
    m.db!.fail({ table: "api_idempotency_keys", op: "*", message: "down" });
    const res = await post({ idem: "a" });
    expect([res.status, res.body.code]).toEqual([503, "idempotency_unavailable"]);
    expect(scans()).toEqual([]);
    expect((await post()).status).toBe(202);
  });

  it("checks the key, its scope and the rate limit before any replay", async () => {
    const first = await post({ idem: "a" });
    const key = m.db!.rows("api_keys")[0];
    const refused = async (status: number) => {
      const res = await post({ idem: "a" });
      expect([res.status, res.replayed]).toEqual([status, undefined]);
      expect(JSON.stringify(res.body)).not.toContain(first.body.scan_id);
    };

    key.scopes = ["scans:read"];
    await refused(403);
    key.scopes = ["scans:write"];
    key.revoked_at = new Date().toISOString();
    await refused(401);
    key.revoked_at = null;
    m.rateLimit.mockResolvedValueOnce({ allowed: false, retryAfterSeconds: 9 });
    await refused(429);
    expect((await post({ idem: "a" })).replayed).toBe("true");
  });

  it("keeps the target's address out of the stored row", async () => {
    await post({ idem: "a", target: "https://user:hunter2@shop.example.com/" });
    expect(JSON.stringify(m.db!.rows("api_idempotency_keys"))).not.toMatch(/hunter2|shop\.example/);
  });
});
