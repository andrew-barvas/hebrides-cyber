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
import flawsHandler from "@/pages/api/threats/software/[id]/flaws";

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
    software_flaw_statements: [],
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

  it("finds a part across the caller's own lists", async () => {
    await call(listHandler, "POST", { body });
    holder.db!.rows("software_lists").find((l) => l.id === THEIRS)!.components = [{ e: "npm", n: "abc", v: "1" }];
    const find = async (text: string) => {
      const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method: "GET", query: { find: text } });
      await listHandler(req, res);
      return { status: res._getStatusCode(), body: res._getJSONData() as { found: { lists: unknown[] } } };
    };
    expect(await find("a")).toMatchObject({ status: 400 });
    expect(await find("ab")).toEqual({ status: 200, body: { found: { lists: [], total: 0, incomplete: 1 } } });
    mine()[0].components = [{ e: "npm", n: "abc", v: "2" }];
    expect((await find("abc")).body.found.lists).toEqual([{ id: mine()[0].id, name: "Till", parts: [{ e: "npm", n: "abc", v: "2", flawed: false }] }]);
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

describe("/api/threats/software/[id]/flaws", () => {
  const LIST = "66666666-6666-4666-8666-666666666666";
  const inDays = (n: number) => new Date(Date.now() + n * 86_400_000).toISOString().slice(0, 10);
  const say = { e: "npm", n: "a", v: "1", flaw: "GHSA-1", justification: "vulnerable_code_not_in_execute_path", detail: "We never call it", reviewOn: inDays(90) };
  const said = () => holder.db!.rows("software_flaw_statements");
  const withList = (exploited = false) =>
    seed("pro", [{ id: LIST, owner: ME, name: "Mine", components: body.parts, result: { checked: 1, affected: [{ e: "npm", n: "a", v: "1", flaws: ["GHSA-1"], fixed: null }], flaws: { "GHSA-1": { id: "GHSA-1", cves: [], severity: "high", exploited, summary: "" } }, exploitedKnown: true, withoutDetails: 0 } }]);

  it("saves what was said, changes it in place, and records both", async () => {
    withList(true);
    const res = await call(flawsHandler, "PUT", { id: LIST, body: say });
    expect(res._getStatusCode()).toBe(200);
    expect(res._getJSONData()).toMatchObject({ statement: { list_id: LIST, part: "a", version: "1", flaw_id: "GHSA-1", review_on: inDays(90), exploited_when_set: true } });
    expect((await call(flawsHandler, "PUT", { id: LIST, body: { ...say, detail: "Checked again today" } }))._getStatusCode()).toBe(200);
    expect(said()).toEqual([expect.objectContaining({ owner: ME, detail: "Checked again today" })]);
    expect(holder.db!.rows("audit_logs")).toEqual(Array(2).fill(expect.objectContaining({ action: "software_flaw.set_aside", owner: ME })));
    // What was said comes with the lists.
    expect((await call(listHandler, "GET"))._getJSONData()).toMatchObject({ statements: [{ flaw_id: "GHSA-1" }] });
  });

  it("needs a reason, an explanation and a date within a year", async () => {
    withList();
    for (const over of [{ justification: "because" }, { detail: "  short  " }, { reviewOn: inDays(0) }, { reviewOn: inDays(366) }, { reviewOn: "soon" }, { reviewOn: undefined }]) {
      expect((await call(flawsHandler, "PUT", { id: LIST, body: { ...say, ...over } }))._getStatusCode(), JSON.stringify(over)).toBe(400);
    }
    expect(said()).toEqual([]);
  });

  it("only takes a flaw the latest result lists for that part", async () => {
    withList();
    for (const over of [{ v: "2" }, { flaw: "GHSA-2" }, { n: "b" }]) expect((await call(flawsHandler, "PUT", { id: LIST, body: { ...say, ...over } }))._getStatusCode()).toBe(409);
    expect(said()).toEqual([]);
  });

  it("makes room from parts the list no longer has, then refuses", async () => {
    const old = (part: string) => Array.from({ length: 500 }, (_, i) => ({ id: `s${String(i).padStart(3, "0")}`, owner: ME, list_id: LIST, ecosystem: "npm", part, version: "1", flaw_id: `F${i}` }));
    withList();
    said().push(...old("gone"));
    expect((await call(flawsHandler, "PUT", { id: LIST, body: say }))._getStatusCode()).toBe(200);
    expect(said()).toHaveLength(1);
    withList();
    said().push(...old("a"));
    expect((await call(flawsHandler, "PUT", { id: LIST, body: say }))._getStatusCode()).toBe(400);
    expect(said()).toHaveLength(500);
  });

  it("withdraws it once, and only from its own list", async () => {
    withList();
    const id = "77777777-7777-4777-8777-777777777777";
    said().push({ id, owner: ME, list_id: LIST, part: "a", version: "1", flaw_id: "GHSA-1" });
    expect((await call(flawsHandler, "DELETE", { id: THEIRS, body: { statementId: id } }))._getStatusCode()).toBe(404);
    expect((await call(flawsHandler, "DELETE", { id: LIST, body: { statementId: id } }))._getStatusCode()).toBe(204);
    expect((await call(flawsHandler, "DELETE", { id: LIST, body: { statementId: id } }))._getStatusCode()).toBe(404);
    expect(said()).toEqual([]);
    expect(holder.db!.rows("audit_logs")).toEqual([expect.objectContaining({ action: "software_flaw.counted_again" })]);
  });

  it("fails rather than showing lists without what was said", async () => {
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    holder.db!.fail({ table: "software_flaw_statements", op: "select", message: "down" });
    expect((await call(listHandler, "GET"))._getStatusCode()).toBe(500);
  });
});
