// /api/threats/software and /[id]: who may use them, and what is stored.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiHandler, NextApiRequest, NextApiResponse } from "next";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";

const { holder, authMock, limitMock, batchMock } = vi.hoisted(() => ({ holder: { db: null as MemoryDb | null }, authMock: vi.fn(), limitMock: vi.fn(), batchMock: vi.fn() }));
vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: authMock,
  supabaseAdmin: new Proxy({}, { get: (_t, prop) => (holder.db!.client as unknown as Record<string | symbol, unknown>)[prop] }),
}));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: limitMock }));
vi.mock("@sentry/nextjs", () => ({ captureMessage: vi.fn(), captureException: vi.fn() }));
vi.mock("@/lib/scanners/osv", async (orig) => ({ ...(await orig<object>()), queryOsvBatch: batchMock, fetchOsvVulnDetails: async () => ({ details: new Map(), failed: [] }) }));
vi.mock("@/lib/scanners/threatIntel", async (orig) => ({ ...(await orig<object>()), loadKev: async () => new Map() }));

import listHandler from "@/pages/api/threats/software";
import oneHandler from "@/pages/api/threats/software/[id]";

const ME = "11111111-1111-4111-8111-111111111111";
const OTHER = "44444444-4444-4444-8444-444444444444";
const THEIRS = "55555555-5555-4555-8555-555555555555";
const skipped = { unidentified: 1, noVersion: 0, unsupported: 0, overLimit: 0 };
const body = { name: "Till", format: "spdx", parts: [{ e: "npm", n: "a", v: "1" }], total: 2, skipped };

function seed(plan = "pro", lists: Array<Record<string, unknown>> = []) {
  holder.db = memoryDb({
    users: [],
    subscriptions: [{ owner: ME, plan, status: "active" }],
    tool_kill_switches: [],
    audit_logs: [],
    software_lists: [{ id: THEIRS, owner: OTHER, name: "Till", format: "spdx", components: [], total_parts: 1, skipped, result: null, checked_at: null, check_failed_at: null }, ...lists],
  });
}
const mine = () => holder.db!.rows("software_lists").filter((l) => l.owner === ME);
type Row = Record<string, unknown> & { id: string; result: { affected: unknown[] } };
const json = (r: { _getJSONData: () => unknown }) => r._getJSONData() as { list: Row; lists: Row[] };
async function call(handler: NextApiHandler, method: RequestMethod, opts: { body?: unknown; id?: string } = {}) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body: opts.body as Record<string, unknown>, query: opts.id ? { id: opts.id } : {} });
  await handler(req, res);
  return res;
}

beforeEach(() => {
  vi.stubEnv("THREAT_WATCH_ENABLED", "true");
  seed();
  authMock.mockResolvedValue({ ownerId: ME, via: "session" });
  limitMock.mockResolvedValue({ allowed: true });
  batchMock.mockReset().mockResolvedValue({ ok: true, vulnIds: [["GHSA-1"]] });
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe("/api/threats/software", () => {
  it("saves a list, checks it, and shows only the caller's own", async () => {
    const res = await call(listHandler, "POST", { body });
    expect(res._getStatusCode()).toBe(201);
    expect(json(res).list).toMatchObject({ name: "Till", result: { checked: 1, affected: [{ n: "a", flaws: ["GHSA-1"] }] }, check_failed_at: null });
    expect(holder.db!.rows("audit_logs")).toEqual([expect.objectContaining({ action: "software_list.created", owner: ME })]);
    const { lists } = json(await call(listHandler, "GET"));
    expect(lists).toHaveLength(1);
    expect(lists[0].id).not.toBe(THEIRS);
  });

  it("replaces the list of the same name, without keeping the old result", async () => {
    await call(listHandler, "POST", { body });
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    batchMock.mockResolvedValue({ ok: false, error: "HTTP 503" });
    const res = await call(listHandler, "POST", { body: { ...body, parts: [{ e: "npm", n: "b", v: "2" }] } });
    expect(res._getStatusCode()).toBe(201);
    expect(mine()).toEqual([expect.objectContaining({ components: [{ e: "npm", n: "b", v: "2" }], result: null, checked_at: null, check_failed_at: expect.any(String) })]);
  });

  it("refuses a bad list, an eleventh one, and too many checks", async () => {
    expect((await call(listHandler, "POST", { body: { ...body, parts: [] } }))._getStatusCode()).toBe(400);
    expect((await call(listHandler, "POST", { body: { ...body, parts: [{ e: "deb", n: "a", v: "1" }] } }))._getStatusCode()).toBe(400);
    seed("pro", Array.from({ length: 10 }, (_, i) => ({ id: `l${i}`, owner: ME, name: `L${i}` })));
    expect((await call(listHandler, "POST", { body }))._getStatusCode()).toBe(400);
    expect(mine()).toHaveLength(10);
    limitMock.mockResolvedValue({ allowed: false, retryAfterSeconds: 9 });
    expect((await call(listHandler, "POST", { body }))._getStatusCode()).toBe(429);
  });

  it("is for Pro and up, from a session, once Threat Watch is on", async () => {
    seed("basic");
    expect((await call(listHandler, "GET"))._getStatusCode()).toBe(403);
    authMock.mockResolvedValue({ ownerId: ME, via: "api_key" });
    expect((await call(listHandler, "GET"))._getStatusCode()).toBe(403);
    authMock.mockResolvedValue(null);
    expect((await call(listHandler, "GET"))._getStatusCode()).toBe(401);
    vi.stubEnv("THREAT_WATCH_ENABLED", "");
    expect((await call(listHandler, "GET"))._getStatusCode()).toBe(404);
  });
});

describe("/api/threats/software/[id]", () => {
  it("checks again and deletes the caller's own list", async () => {
    await call(listHandler, "POST", { body });
    const id = "66666666-6666-4666-8666-666666666666";
    mine()[0].id = id;
    batchMock.mockResolvedValue({ ok: true, vulnIds: [[]] });
    expect(json(await call(oneHandler, "POST", { id })).list.result.affected).toEqual([]);
    expect((await call(oneHandler, "DELETE", { id }))._getStatusCode()).toBe(204);
    expect(mine()).toEqual([]);
  });

  it("answers 404 for another account's list, and changes nothing", async () => {
    const before = JSON.stringify(holder.db!.rows("software_lists"));
    for (const method of ["POST", "DELETE"] as const) for (const id of [THEIRS, "not-an-id"]) expect((await call(oneHandler, method, { id }))._getStatusCode()).toBe(404);
    expect(JSON.stringify(holder.db!.rows("software_lists"))).toBe(before);
    expect(batchMock).not.toHaveBeenCalled();
  });
});
