// Software parts lists for a team and for an agency's client (TW-37): who sees
// which list, who may change one, and whose name goes in the log.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiHandler, NextApiRequest, NextApiResponse } from "next";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";

const { holder, authMock, batchMock, deliverMock } = vi.hoisted(() => ({ holder: { db: null as MemoryDb | null }, authMock: vi.fn(), batchMock: vi.fn(), deliverMock: vi.fn() }));
vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: authMock,
  supabaseAdmin: new Proxy({}, { get: (_t, prop) => (holder.db!.client as unknown as Record<string | symbol, unknown>)[prop] }),
}));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: async () => ({ allowed: true }) }));
vi.mock("@sentry/nextjs", () => ({ captureMessage: vi.fn(), captureException: vi.fn() }));
vi.mock("@/lib/attackSurfaceMonitor", async (orig) => ({ ...(await orig<object>()), deliverNotice: deliverMock }));
vi.mock("@/lib/scanners/osv", async (orig) => ({
  ...(await orig<object>()),
  queryOsvBatch: batchMock,
  fetchOsvVulnDetails: async () => ({ details: new Map([["GHSA-1", { id: "GHSA-1", aliases: ["CVE-2026-1111"], summary: "Bad", affected: [] }]]), failed: [] }),
}));
vi.mock("@/lib/scanners/threatIntel", async (orig) => ({ ...(await orig<object>()), loadKev: async () => new Map([["CVE-2026-1111", { ransomware: false }]]) }));

import listHandler from "@/pages/api/threats/software";
import oneHandler from "@/pages/api/threats/software/[id]";
import flawsHandler from "@/pages/api/threats/software/[id]/flaws";

const AGENCY = "00000000-0000-4000-8000-0000000000a1";
const OTHER = "00000000-0000-4000-8000-0000000000a2";
const STAFF = "00000000-0000-4000-8000-0000000000b1";
const BAKERY = "00000000-0000-4000-8000-000000000001";
const OLD = "00000000-0000-4000-8000-000000000002";
const THEIRS = "00000000-0000-4000-8000-000000000003";
const TILL = "00000000-0000-4000-8000-000000000011";
const SHARED = "00000000-0000-4000-8000-000000000012";

const skipped = { unidentified: 0, noVersion: 0, unsupported: 0, overLimit: 0 };
const flaw = { id: "GHSA-1", cves: ["CVE-2026-1111"], severity: "high", exploited: true, summary: "Bad" };
const result = { checked: 1, affected: [{ e: "npm", n: "a", v: "1", flaws: ["GHSA-1"], fixed: null }], flaws: { "GHSA-1": flaw }, exploitedKnown: true, withoutDetails: 0 };
const list = (id: string, name: string, client_id: string | null) => ({ id, owner: AGENCY, name, client_id, format: "spdx", components: [{ e: "npm", n: "a", v: "1" }], total_parts: 1, skipped, result, checked_at: "2026-12-30T10:00:00Z", check_failed_at: null, told_flaws: [] });
const said = (id: string, list_id: string) => ({ id, owner: AGENCY, list_id, ecosystem: "npm", part: "a", version: "1", flaw_id: "GHSA-1", justification: "component_not_present", detail: `About ${list_id}`, review_on: "2099-01-01", exploited_when_set: true, updated_at: "2026-12-30T10:00:00Z" });
const upload = { name: "New", format: "spdx", parts: [{ e: "npm", n: "a", v: "1" }], total: 1, skipped };
const setAside = { e: "npm", n: "a", v: "1", flaw: "GHSA-1", justification: "component_not_present", detail: "Only in the test build", reviewOn: new Date(Date.now() + 30 * 86_400_000).toISOString().slice(0, 10) };

let db: MemoryDb;
const as = (id: string) => authMock.mockResolvedValue({ ownerId: id, via: "session" });
const role = (r: string) => (db.rows("team_members")[0].role = r);
const plan = (p: string) => (db.rows("subscriptions")[0].plan = p);
const lists = () => db.rows("software_lists");
const audited = () => db.rows("audit_logs").map((a) => [a.action, a.actor_id ?? a.actor, a.owner]);
async function call(handler: NextApiHandler, method: RequestMethod, { id, body, account = AGENCY }: { id?: string; body?: unknown; account?: string | null } = {}) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body: body as Record<string, unknown>, query: { ...(id && { id }), ...(account && { account }) } });
  await handler(req, res);
  const text = String(res._getData());
  return { status: res._getStatusCode(), text, body: (text ? JSON.parse(text) : null) as any }; // eslint-disable-line @typescript-eslint/no-explicit-any
}
const find = async () => {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method: "GET", query: { account: AGENCY, find: "aa" } });
  for (const l of lists()) l.components = [{ e: "npm", n: "aa", v: "1" }];
  await listHandler(req, res);
  return (res._getJSONData() as { found: { lists: { name: string }[] } }).found.lists.map((l) => l.name);
};
const names = (body: { lists: { name: string }[] }) => body.lists.map((l) => l.name);

beforeEach(() => {
  vi.stubEnv("THREAT_WATCH_ENABLED", "true");
  vi.spyOn(console, "error").mockImplementation(() => {});
  as(STAFF);
  batchMock.mockReset().mockResolvedValue({ ok: true, vulnIds: [["GHSA-1"]] });
  deliverMock.mockReset().mockResolvedValue({ delivered: true, errors: [] });
  db = memoryDb({
    users: [AGENCY, OTHER, STAFF].map((id, i) => ({ id, email: `u${i}@example.test`, is_admin: false })),
    subscriptions: [{ id: "s1", owner: AGENCY, plan: "agency", status: "active" }, { id: "s2", owner: OTHER, plan: "agency", status: "active" }],
    teams: [{ id: "team", owner_id: AGENCY, two_step_required_from: null }],
    team_members: [{ id: "tm", team_id: "team", user_id: STAFF, role: "developer" }],
    tool_kill_switches: [],
    audit_logs: [],
    clients: [
      { id: BAKERY, owner: AGENCY, name: "Bakery", archived_at: null },
      { id: OLD, owner: AGENCY, name: "Old client", archived_at: "2026-11-01T00:00:00Z" },
      { id: THEIRS, owner: OTHER, name: "Not yours", archived_at: null },
    ],
    client_sites: [],
    software_lists: [list(TILL, "Till", BAKERY), list(SHARED, "Shared", null)],
    software_flaw_statements: [said("00000000-0000-4000-8000-000000000021", TILL), said("00000000-0000-4000-8000-000000000022", SHARED)],
  });
  holder.db = db;
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe("a team's software parts lists", () => {
  it.each(["admin", "developer"])("are all there for %s, with the clients to choose from", async (r) => {
    role(r);
    const got = await call(listHandler, "GET");
    expect(got.status).toBe(200);
    expect(names(got.body)).toEqual(["Shared", "Till"]);
    expect(await find()).toEqual(["Shared", "Till"]);
    expect(got.body).toMatchObject({ canAct: true, clients: [{ id: BAKERY, name: "Bakery", archived: false }, { id: OLD, name: "Old client", archived: true }] });
    expect(got.body.statements).toHaveLength(2);
  });

  it.each(["auditor", "member"])("show %s nothing of any client's, and can't be changed by them", async (r) => {
    role(r);
    const got = await call(listHandler, "GET");
    expect(names(got.body)).toEqual(["Shared"]);
    expect(await find()).toEqual(["Shared"]);
    expect(got.body).toMatchObject({ canAct: false, clients: null });
    expect(got.text).not.toMatch(new RegExp(`Bakery|Till|${TILL}|${BAKERY}`));
    const before = JSON.stringify([lists(), db.rows("software_flaw_statements")]);
    for (const [handler, method, opts] of [
      [listHandler, "POST", { body: upload }],
      [oneHandler, "POST", { id: SHARED }],
      [oneHandler, "PATCH", { id: SHARED, body: { clientId: BAKERY } }],
      [oneHandler, "DELETE", { id: SHARED }],
      [flawsHandler, "PUT", { id: SHARED, body: setAside }],
      [flawsHandler, "DELETE", { id: SHARED, body: { statementId: "00000000-0000-4000-8000-000000000022" } }],
    ] as const) expect((await call(handler, method, opts)).status).toBe(403);
    expect(JSON.stringify([lists(), db.rows("software_flaw_statements")])).toBe(before);
  });

  it("are changed under the name of whoever did it", async () => {
    expect((await call(listHandler, "POST", { body: upload })).status).toBe(201);
    expect((await call(oneHandler, "POST", { id: TILL })).status).toBe(200);
    expect((await call(flawsHandler, "PUT", { id: TILL, body: setAside })).status).toBe(200);
    expect((await call(oneHandler, "DELETE", { id: SHARED })).status).toBe(204);
    expect(lists().every((l) => l.owner === AGENCY)).toBe(true);
    expect(audited()).toEqual(["software_list.created", "software_flaw.set_aside", "software_list.deleted"].map((a) => [a, STAFF, AGENCY]));
  });

  it("still tell the owner about a flaw now used in attacks when a teammate uploads or checks", async () => {
    await call(listHandler, "POST", { body: upload });
    expect(deliverMock).toHaveBeenCalledTimes(1);
    expect(lists().find((l) => l.name === "New")!.told_flaws).toEqual(["GHSA-1"]);
    await call(oneHandler, "POST", { id: TILL });
    expect(deliverMock).toHaveBeenCalledTimes(2);
    await call(oneHandler, "POST", { id: TILL });
    expect(deliverMock).toHaveBeenCalledTimes(2);
    // The owner sees it on the page, so needs no email.
    as(AGENCY);
    await call(oneHandler, "POST", { id: SHARED });
    expect(deliverMock).toHaveBeenCalledTimes(2);
  });

  it("aren't there for someone on no team, and follow the account's plan", async () => {
    as(OTHER);
    expect((await call(listHandler, "GET")).status).toBe(404);
    expect((await call(oneHandler, "DELETE", { id: TILL })).status).toBe(404);
    // Another account's list, asked for in your own.
    expect((await call(oneHandler, "PATCH", { id: TILL, body: { clientId: THEIRS }, account: null })).status).toBe(404);
    as(STAFF);
    plan("basic");
    expect((await call(listHandler, "GET")).status).toBe(403);
  });
});

describe("whose client a list is for", () => {
  const choose = (clientId: unknown, id = SHARED) => call(oneHandler, "PATCH", { id, body: { clientId } });

  it("is chosen, logged by name, and taken away", async () => {
    const got = await choose(BAKERY);
    expect(got.status).toBe(200);
    expect(got.body.list).toMatchObject({ id: SHARED, client_id: BAKERY });
    expect((await choose(null)).body.list.client_id).toBeNull();
    expect(db.rows("audit_logs").map((a) => a.metadata)).toEqual([{ name: "Shared", client: "Bakery" }, { name: "Shared", client: "none" }]);
  });

  it.each([
    ["another account's client", THEIRS, 404],
    ["an archived one", OLD, 409],
    ["something that isn't an id", "bakery", 400],
  ])("can't be %s", async (_n, clientId, status) => {
    expect((await choose(clientId)).status).toBe(status);
    expect(lists().find((l) => l.id === SHARED)!.client_id).toBeNull();
  });

  it("needs the Agency plan, though it can always be taken away", async () => {
    plan("pro");
    expect((await call(listHandler, "GET")).body.clients).toBeNull();
    expect((await choose(BAKERY)).status).toBe(403);
    expect((await choose(null, TILL)).status).toBe(200);
  });

  it("stays when the list is replaced", async () => {
    await call(listHandler, "POST", { body: { ...upload, name: "Till" } });
    expect(lists().find((l) => l.name === "Till")!.client_id).toBe(BAKERY);
  });

  it("isn't guessed at when the clients can't be read", async () => {
    db.fail({ table: "clients", op: "select", message: "down" });
    expect((await call(listHandler, "GET")).status).toBe(500);
    expect((await choose(BAKERY)).status).toBe(500);
  });
});

describe("how many lists an account can keep", () => {
  const fill = (n: number) => lists().push(...Array.from({ length: n - lists().length }, (_, i) => ({ id: `l${i}`, owner: AGENCY, name: `L${i}`, client_id: null })));
  it("is 10, or 50 on the Agency plan", async () => {
    fill(10);
    expect((await call(listHandler, "POST", { body: upload })).status).toBe(201);
    plan("pro");
    const refused = await call(listHandler, "POST", { body: { ...upload, name: "One more" } });
    expect(refused).toMatchObject({ status: 400, body: { error: expect.stringContaining("up to 10 lists") } });
    plan("agency");
    fill(50);
    expect((await call(listHandler, "POST", { body: { ...upload, name: "One more" } })).body.error).toContain("up to 50 lists");
    expect((await call(listHandler, "GET")).body.lists).toHaveLength(50);
  });
});
