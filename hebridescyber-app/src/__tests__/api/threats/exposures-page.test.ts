// The exposures page's routes (E-80 phase 7a), over the in-memory database
// with the real library behind them: who may do what, and that a filter is
// checked the same way whoever sends it. The SQL itself is tested against
// real Postgres in tests/db/threatViews.db.test.ts.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import type { MemoryDb } from "@/lib/threatWatch/testDb";

const { authMock, gateMock, holder } = vi.hoisted(() => ({ authMock: vi.fn(), gateMock: vi.fn(), holder: { db: null as unknown } }));
vi.mock("@/lib/apiAuth", () => {
  const client = () => (holder.db as MemoryDb).client;
  return { authenticateApiRequest: authMock, supabaseAdmin: { from: (t: string) => client().from(t), rpc: (f: string, a: Record<string, unknown>) => client().rpc(f, a) } };
});
vi.mock("@/lib/planAccess", async (orig) => ({ ...(await orig<typeof import("@/lib/planAccess")>()), planGate: gateMock }));
vi.mock("@sentry/nextjs", () => ({ captureMessage: vi.fn(), captureException: vi.fn() }));

import { memoryDb } from "@/lib/threatWatch/testDb";
import assetHandler from "@/pages/api/threats/assets/[id]";
import coverageHandler from "@/pages/api/threats/coverage";
import listedHandler from "@/pages/api/threats/listed";
import bulkHandler from "@/pages/api/threats/exposures/bulk";
import listHandler from "@/pages/api/threats/exposures/index";
import optionsHandler from "@/pages/api/threats/exposures/options";
import mitigationsHandler from "@/pages/api/threats/exposures/[id]/mitigations";
import tagHandler from "@/pages/api/threats/tags/[id]";
import tagsHandler from "@/pages/api/threats/tags/index";
import viewHandler from "@/pages/api/threats/views/[id]";
import viewsHandler from "@/pages/api/threats/views/index";

const id = (n: number) => `0000000${n}-0000-4000-8000-000000000000`;
const OWNER = id(1), ADMIN = id(2), DEV = id(3), AUDITOR = id(4), STRANGER = id(5), EXPOSURE = id(6), THREAT = id(7), ASSET = id(8), TAG = id(9);

type Handler = (req: NextApiRequest, res: NextApiResponse) => unknown;
let db: MemoryDb;
async function call(handler: Handler, method: RequestMethod, opts: { as?: string; body?: unknown; query?: Record<string, string> } = {}) {
  const as = opts.as ?? OWNER;
  authMock.mockResolvedValueOnce({ ownerId: as, via: "session" });
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query: { ...(as === OWNER ? {} : { account: OWNER }), ...opts.query }, body: (opts.body ?? {}) as never });
  await handler(req, res);
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  return { status: res._getStatusCode(), body: res._getJSONData() as any };
}
const asked: Array<[string, Record<string, unknown>]> = [];

beforeEach(() => {
  vi.stubEnv("THREAT_WATCH_ENABLED", "true");
  vi.spyOn(console, "error").mockImplementation(() => {});
  authMock.mockReset().mockResolvedValue(null);
  gateMock.mockReset().mockResolvedValue("ok");
  db = memoryDb({
    users: [OWNER, ADMIN, DEV, AUDITOR, STRANGER].map((u) => ({ id: u, email: `${u}@example.test` })),
    teams: [{ id: "team", owner_id: OWNER }],
    team_members: [[ADMIN, "admin"], [DEV, "developer"], [AUDITOR, "auditor"]].map(([user_id, role]) => ({ team_id: "team", user_id, role })),
    threats: [{ id: THREAT, slug: "big-one", name: "Big one", status: "published", current_version: 1 }, { id: id(0), slug: "draft", name: "Draft", status: "draft" }],
    threat_assets: [{ id: ASSET, owner: OWNER, kind: "web_host", asset_key: "www.example.test", label: "www.example.test" }],
    threat_exposures: [{ id: EXPOSURE, owner: OWNER, threat_id: THREAT, asset_id: ASSET, verdict: "exposed", confidence: "high", status: "open", assignee: null, patched_at: null }],
    account_tags: [{ id: TAG, owner: OWNER, name: "Finance" }],
  });
  asked.length = 0;
  db.functions.threat_exposure_page = (a) => (asked.push(["page", a]), []);
  db.functions.threat_exposure_groups = (a) => (asked.push(["groups", a]), [{ group_key: "big-one", group_label: "Big one", total: 3, exposed: 2, possibly: 1, overdue: 0, top_priority: 80 }]);
  holder.db = db;
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

const VIEW = { name: "Urgent", filters: { verdict: ["exposed"] }, sort: "due", group: null, columns: ["threat"] };

describe("who can reach them", () => {
  const routes: Array<[string, Handler, RequestMethod, Record<string, string>, unknown, "view" | "act"]> = [
    ["list", listHandler, "GET", {}, {}, "view"],
    ["options", optionsHandler, "GET", {}, {}, "view"],
    ["coverage", coverageHandler, "GET", {}, {}, "view"],
    ["listed", listedHandler, "GET", {}, {}, "view"],
    ["views", viewsHandler, "GET", {}, {}, "view"],
    ["bulk", bulkHandler, "POST", {}, { action: "assign", ids: [EXPOSURE], assignee: null }, "act"],
    ["tags", tagsHandler, "POST", {}, { name: "Sales" }, "act"],
    ["tag", tagHandler, "DELETE", { id: TAG }, {}, "act"],
    ["asset", assetHandler, "PATCH", { id: ASSET }, { criticality: "high" }, "act"],
    ["mitigations", mitigationsHandler, "POST", { id: EXPOSURE }, { description: "Blocked at the firewall" }, "act"],
  ];

  it.each(routes)("%s: hidden when off, session only, Pro on the owning account, 404 to strangers", async (_n, handler, method, query, body, need) => {
    vi.stubEnv("THREAT_WATCH_ENABLED", "");
    expect((await call(handler, method, { query, body })).status).toBe(404);
    vi.stubEnv("THREAT_WATCH_ENABLED", "true");
    expect((await call(handler, "PUT", { query, body })).status).toBe(405);
    for (const [caller, status] of [[null, 401], [{ ownerId: OWNER, via: "key" }, 403]] as const) {
      authMock.mockReset().mockResolvedValueOnce(caller);
      const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query, body: body as never });
      await handler(req, res);
      expect(res._getStatusCode()).toBe(status);
    }
    authMock.mockReset();
    expect((await call(handler, method, { as: STRANGER, query, body })).status).toBe(404);
    expect((await call(handler, method, { as: AUDITOR, query, body })).status).toBe(need === "act" ? 403 : 200);
    gateMock.mockImplementation(async (_s: unknown, _o: string, tier: string) => (tier === "pro" ? "denied" : "ok"));
    const basic = await call(handler, method, { as: ADMIN, query, body });
    expect([basic.status, basic.body.code]).toEqual([403, "plan_required"]);
    expect(gateMock.mock.calls.every((c) => c[1] === OWNER)).toBe(true);
    gateMock.mockResolvedValue("ok");
  });

  it("a database error is a fixed message", async () => {
    db.fail({ table: "rpc", op: "threat_exposure_page", message: "relation secret_table broke" });
    const r = await call(listHandler, "GET");
    expect(r.status).toBe(500);
    expect(JSON.stringify(r.body)).not.toContain("secret_table");
  });
});

describe("GET /api/threats/exposures", () => {
  it("counts and groups with the first page only", async () => {
    const r = await call(listHandler, "GET", { query: { verdict: "exposed,error", assignee: "me", group: "threat", limit: "10" }, as: DEV });
    expect(r.body).toEqual({ exposures: [], nextCursor: null, total: 3, groups: [{ key: "big-one", label: "Big one", total: 3, exposed: 2, possibly: 1, overdue: 0, topPriority: 80 }] });
    // "Me" is the person asking, on the account's list; every call gets the same filters.
    expect(asked.every(([, a]) => a.p_owner === OWNER && JSON.stringify(a.p_filters) === JSON.stringify({ verdict: ["exposed", "error"], assignee: DEV }))).toBe(true);
    expect(asked.map(([f]) => f).sort()).toEqual(["groups", "groups", "page"]);
  });

  it.each([{ verdict: "safe" }, { colour: "red" }, { limit: "0" }, { limit: "101" }, { cursor: "nope" }, { group: "colour" }])("400 for %j", async (query) => {
    const r = await call(listHandler, "GET", { query: query as unknown as Record<string, string> });
    expect([r.status, typeof r.body.error]).toEqual([400, "string"]);
  });

  it("an uncounted total is unknown, and groups that can't be read fail the page", async () => {
    db.fail({ table: "rpc", op: "threat_exposure_groups", message: "boom", once: true });
    expect((await call(listHandler, "GET")).body.total).toBeNull();
    db.fail({ table: "rpc", op: "threat_exposure_groups", message: "boom" });
    expect((await call(listHandler, "GET", { query: { group: "tag" } })).status).toBe(500);
  });
});

describe("GET /api/threats/exposures/options", () => {
  it("lists published threats, tags, people and what this person may do", async () => {
    const r = await call(optionsHandler, "GET", { as: ADMIN });
    expect(r.body).toMatchObject({ threats: [{ slug: "big-one", name: "Big one" }], tags: [{ id: TAG, name: "Finance" }], viewerId: ADMIN, rights: { act: true, tag: true, manageTags: true, context: true, devices: false } });
    expect(r.body.people).toHaveLength(4);
    expect((await call(optionsHandler, "GET")).body.rights.devices).toBe(true);
    expect((await call(optionsHandler, "GET", { as: DEV })).body.rights).toEqual({ act: true, tag: true, manageTags: false, context: false, devices: false });
    expect((await call(optionsHandler, "GET", { as: AUDITOR })).body.rights).toEqual({ act: false, tag: false, manageTags: false, context: false, devices: false });
  });

  it("a list that can't be read is null, not empty", async () => {
    db.fail({ table: "threats", op: "select", message: "boom", once: true });
    db.fail({ table: "account_tags", op: "select", message: "boom", once: true });
    expect((await call(optionsHandler, "GET")).body).toMatchObject({ threats: null, tags: null });
  });
});

describe("saved views", () => {
  it("are made, changed and deleted, and a personal one is 404 to everyone else", async () => {
    const made = await call(viewsHandler, "POST", { as: DEV, body: VIEW });
    expect(made.status).toBe(201);
    const query = { id: made.body.view.id as string };
    // The memory database's ids aren't UUIDs; production's are.
    db.rows("saved_views")[0].id = query.id = id(0);
    expect((await call(viewsHandler, "GET", { as: DEV })).body.views).toHaveLength(1);
    expect((await call(viewsHandler, "GET")).body.views).toEqual([]);
    expect((await call(viewHandler, "PATCH", { query, body: { name: "Seen" } })).status).toBe(404);
    expect((await call(viewHandler, "DELETE", { query })).status).toBe(404);
    expect((await call(viewHandler, "PATCH", { as: DEV, query, body: { shared: true } })).body.view).toMatchObject({ shared: true });
    expect((await call(viewsHandler, "GET")).body.views).toHaveLength(1);
    expect((await call(viewHandler, "PATCH", { as: DEV, query, body: {} })).status).toBe(400);
    expect((await call(viewHandler, "PATCH", { as: DEV, query: { id: "x" }, body: { name: "y" } })).status).toBe(404);
    expect((await call(viewHandler, "DELETE", { as: DEV, query })).body).toEqual({ ok: true });
  });

  it("take the page's filters and nothing else, and anyone can keep their own", async () => {
    expect((await call(viewsHandler, "POST", { body: { ...VIEW, filters: { colour: "red" } } })).status).toBe(400);
    expect((await call(viewsHandler, "POST", { as: AUDITOR, body: VIEW })).status).toBe(201);
    expect((await call(viewsHandler, "POST", { as: AUDITOR, body: { ...VIEW, name: "Ours", shared: true } })).status).toBe(403);
    expect((await call(viewsHandler, "POST", { as: AUDITOR, body: VIEW })).status).toBe(409);
    db.fail({ table: "saved_views", op: "select", message: "missing", code: "42P01", once: true });
    expect((await call(viewsHandler, "GET")).status).toBe(503);
  });
});

describe("changes", () => {
  it("bulk answers for every row, and refuses a list it can't take", async () => {
    const r = await call(bulkHandler, "POST", { as: DEV, body: { action: "assign", ids: [EXPOSURE, id(0)], assignee: DEV } });
    expect(r).toMatchObject({ status: 200, body: { changed: 1, failed: 1 } });
    expect(r.body.results.map((x: { ok: boolean }) => x.ok)).toEqual([true, false]);
    const many = Array.from({ length: 26 }, (_, i) => `${String(i).padStart(8, "0")}-0000-4000-8000-000000000000`);
    expect((await call(bulkHandler, "POST", { body: { action: "recheck", ids: many } })).status).toBe(400);
    expect((await call(bulkHandler, "POST", { body: { action: "approve_risk", ids: [EXPOSURE] } })).status).toBe(400);
    db.fail({ table: "threat_exposures", op: "select", message: "boom", once: true });
    expect((await call(bulkHandler, "POST", { body: { action: "assign", ids: [EXPOSURE], assignee: null } })).status).toBe(500);
  });

  it("tags and asset details", async () => {
    expect((await call(tagsHandler, "POST", { as: ADMIN, body: { name: " Sales " } })).body.tag.name).toBe("Sales");
    expect((await call(tagsHandler, "POST", { as: ADMIN, body: { name: "" } })).status).toBe(400);
    expect((await call(tagsHandler, "POST", { as: DEV, body: { name: "More" } })).status).toBe(403);
    expect((await call(tagHandler, "DELETE", { query: { id: "x" } })).status).toBe(404);
    expect((await call(tagHandler, "DELETE", { query: { id: TAG } })).body).toEqual({ ok: true });
    expect((await call(assetHandler, "PATCH", { as: ADMIN, query: { id: ASSET }, body: { environment: "production" } })).body).toEqual({ changed: true });
    expect((await call(assetHandler, "PATCH", { as: DEV, query: { id: ASSET }, body: { environment: "production" } })).status).toBe(403);
    expect((await call(assetHandler, "PATCH", { query: { id: ASSET }, body: {} })).status).toBe(400);
    expect((await call(assetHandler, "PATCH", { query: { id: "x" }, body: { environment: null } })).status).toBe(404);
  });

  it("a mitigation leaves the exposure open", async () => {
    const query = { id: EXPOSURE };
    const made = await call(mitigationsHandler, "POST", { as: DEV, query, body: { description: "Blocked at the firewall" } });
    expect(made.status).toBe(201);
    expect(db.rows("threat_exposures")[0].status).toBe("open");
    expect((await call(mitigationsHandler, "POST", { query, body: { description: "x" } })).status).toBe(400);
    expect((await call(mitigationsHandler, "DELETE", { query, body: { id: "x" } })).status).toBe(400);
    expect((await call(mitigationsHandler, "DELETE", { query, body: { id: id(0) } })).status).toBe(404);
    db.rows("threat_exposure_mitigations")[0].id = id(0);
    expect((await call(mitigationsHandler, "DELETE", { query, body: { id: id(0) } })).body).toEqual({ ok: true });
  });
});
