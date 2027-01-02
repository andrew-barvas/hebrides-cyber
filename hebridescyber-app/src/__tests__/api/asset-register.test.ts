import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import type { FakeDb } from "@/lib/assetRegister/testFakeDb";

const { authMock, gateMock, auditMock, rateMock, holder } = vi.hoisted(() => ({
  authMock: vi.fn(),
  gateMock: vi.fn(),
  auditMock: vi.fn(),
  rateMock: vi.fn(),
  holder: { db: null as unknown as FakeDb },
}));

vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: authMock,
  supabaseAdmin: { from: (t: string) => holder.db.client.from(t) },
}));
vi.mock("@/lib/planAccess", async (orig) => ({ ...(await orig<typeof import("@/lib/planAccess")>()), planGate: gateMock }));
vi.mock("@/lib/audit", () => ({ logAuditEvent: auditMock }));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: rateMock }));
vi.mock("@/lib/estateMap", () => ({
  loadEstateMap: vi.fn(async () => ({
    ok: true,
    map: { domains: [{ domain: "shop.example", hosts: [{ host: "shop.example", kind: "domain", web: null, certificate: null, exposedPorts: [], openFindings: { critical: 0, high: 1, medium: 0, low: 0, info: 0 }, scanId: null, firstSeenAt: null, lastSeenAt: null }] }], totals: {} },
  })),
}));

import { createFakeDb } from "@/lib/assetRegister/testFakeDb";
import { encodeCursor } from "@/lib/assetRegister/filters";
import listHandler from "@/pages/api/asset-register/index";
import itemHandler from "@/pages/api/asset-register/[id]";
import bulkHandler from "@/pages/api/asset-register/bulk";
import siteHandler from "@/pages/api/asset-register/site";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const json = (r: { _getJSONData: () => unknown }) => r._getJSONData() as any;

const OWNER = "aaaaaaaa-0000-4000-8000-000000000001";
const ADMIN = "bbbbbbbb-0000-4000-8000-000000000002";
const DEV = "cccccccc-0000-4000-8000-000000000003";
const VIEWER = "dddddddd-0000-4000-8000-000000000004";
const STRANGER = "eeeeeeee-0000-4000-8000-000000000005";
const WEB = "11111111-1111-4111-8111-111111111111";
const DEVICE = "22222222-2222-4222-8222-222222222222";
const SUB = "33333333-3333-4333-8333-333333333333";
const MT1 = "44444444-4444-4444-8444-444444444444";
const now = new Date().toISOString();

function seed(): FakeDb {
  return createFakeDb({
    teams: [{ id: "team-1", owner_id: OWNER }],
    team_members: [
      { team_id: "team-1", user_id: ADMIN, role: "admin" },
      { team_id: "team-1", user_id: DEV, role: "developer" },
      { team_id: "team-1", user_id: VIEWER, role: "member" },
    ],
    users: [
      { id: OWNER, email: "owner@shop.example" },
      { id: ADMIN, email: "admin@shop.example" },
      { id: DEV, email: "dev@shop.example" },
    ],
    monitored_targets: [
      { id: MT1, owner: OWNER, target_url: "https://shop.example", criticality: "normal", environment: null },
      { id: "mt-2", owner: OWNER, target_url: "http://shop.example", criticality: "normal", environment: null },
    ],
    assets: [
      { id: WEB, owner: OWNER, kind: "web_host", asset_key: "shop.example", label: "shop.example", display_name: null, criticality: "normal", environment: null, internet_facing_derived: true, internet_facing_derived_at: now, internet_facing_manual: false, internet_facing_note: null, status: "active", status_reason: "seen", reappeared_at: null, responsible_user: ADMIN, responsible_name: null, first_seen_at: now, last_seen_at: now, context_updated_at: null, notes: null, retired_at: null, status_changed_at: now },
      { id: SUB, owner: OWNER, kind: "web_host", asset_key: "api.shop.example", label: "api.shop.example", display_name: null, criticality: "normal", environment: null, internet_facing_derived: null, internet_facing_derived_at: null, internet_facing_manual: null, status: "unknown", status_reason: "not_seen_recently", reappeared_at: null, responsible_user: null, responsible_name: null, first_seen_at: now, last_seen_at: now, context_updated_at: null, notes: null, retired_at: null, status_changed_at: now },
      { id: DEVICE, owner: OWNER, kind: "device", asset_key: `device:d1`, label: "Reception PC", display_name: null, criticality: "normal", environment: null, internet_facing_derived: null, internet_facing_derived_at: null, internet_facing_manual: null, status: "active", status_reason: "seen", reappeared_at: null, responsible_user: null, responsible_name: "IT contractor", first_seen_at: now, last_seen_at: now, context_updated_at: null, notes: null, retired_at: null, status_changed_at: now },
    ],
    asset_sources: [
      { asset_id: WEB, owner: OWNER, source: "monitored_target", source_id: MT1, discovered_via: "customer", first_linked_at: now, last_seen_at: null, removed_at: null, removed_reason: null },
      { asset_id: WEB, owner: OWNER, source: "scan_inventory", source_id: "inv-1", discovered_via: null, first_linked_at: now, last_seen_at: now, removed_at: null, removed_reason: null },
    ],
    asset_events: [{ id: 1, asset_id: WEB, owner: OWNER, at: now, kind: "first_seen", from_value: null, to_value: "monitored_target", actor: null, detail: null }],
    agent_devices: [{ id: "d1", owner: OWNER, name: "Reception PC", os_name: "Windows 11", patch_status: "passes" }],
    kit_items: [],
  });
}

function call(handler: (req: NextApiRequest, res: NextApiResponse) => unknown, method: RequestMethod, opts: { query?: Record<string, string | string[]>; body?: unknown } = {}) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query: opts.query ?? {}, body: opts.body as Record<string, unknown> });
  return Promise.resolve(handler(req, res)).then(() => res);
}

const as = (id: string) => authMock.mockResolvedValue({ ownerId: id });

beforeEach(() => {
  holder.db = seed();
  process.env.ASSET_REGISTER_ENABLED = "true";
  authMock.mockReset();
  as(OWNER);
  gateMock.mockReset();
  gateMock.mockResolvedValue("ok");
  auditMock.mockReset();
  rateMock.mockReset();
  rateMock.mockResolvedValue({ allowed: true, retryAfterSeconds: 0 });
  vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => {
  delete process.env.ASSET_REGISTER_ENABLED;
  vi.restoreAllMocks();
});

describe("GET /api/asset-register", () => {
  it("is hidden while the flag is off", async () => {
    delete process.env.ASSET_REGISTER_ENABLED;
    const res = await call(listHandler, "GET");
    expect(res._getStatusCode()).toBe(404);
  });

  it("needs a signed-in caller, a GET and the rate limit", async () => {
    authMock.mockResolvedValue(null);
    expect((await call(listHandler, "GET"))._getStatusCode()).toBe(401);
    as(OWNER);
    expect((await call(listHandler, "POST"))._getStatusCode()).toBe(405);
    rateMock.mockResolvedValue({ allowed: false, retryAfterSeconds: 30 });
    const limited = await call(listHandler, "GET");
    expect(limited._getStatusCode()).toBe(429);
    expect(limited.getHeader("Retry-After")).toBe("30");
  });

  it("lists the owner's active and unknown assets with the summary, devices included", async () => {
    const res = await call(listHandler, "GET");
    expect(res._getStatusCode()).toBe(200);
    const body = json(res);
    expect(body.assets.map((a: { label: string }) => a.label)).toEqual(["Reception PC", "api.shop.example", "shop.example"]);
    const web = body.assets.find((a: { id: string }) => a.id === WEB);
    expect(web.internet_facing).toMatchObject({ value: "yes", conflict: true });
    expect(web.responsible_label).toBe("admin@shop.example");
    expect(body.assets.find((a: { id: string }) => a.id === DEVICE).responsible_label).toBe("IT contractor");
    expect(body.summary).toEqual({ byKind: { web_host: 2, device: 1, kit_item: 0 }, unknown: 1, unassigned: 1, noCriticality: 3 });
    expect(body).toMatchObject({ role: "owner", readOnly: false, nextCursor: null, kindsComplete: true });
  });

  it("never shows device assets to a team member (§10.3), and marks a viewer read-only", async () => {
    as(VIEWER);
    const res = await call(listHandler, "GET", { query: { account: OWNER } });
    const body = json(res);
    expect(body.assets.some((a: { kind: string }) => a.kind === "device")).toBe(false);
    expect(body).toMatchObject({ role: "member", readOnly: true });
  });

  it("refuses someone outside the team, a bad account id, and a plan without the register", async () => {
    as(STRANGER);
    expect((await call(listHandler, "GET", { query: { account: OWNER } }))._getStatusCode()).toBe(404);
    as(OWNER);
    expect((await call(listHandler, "GET", { query: { account: "nope" } }))._getStatusCode()).toBe(400);
    gateMock.mockResolvedValue("denied");
    expect((await call(listHandler, "GET"))._getStatusCode()).toBe(403);
    gateMock.mockResolvedValue("error");
    expect((await call(listHandler, "GET"))._getStatusCode()).toBe(503);
  });

  it("answers 503 when the team tables can't be read", async () => {
    as(ADMIN);
    holder.db.failures.teams = { message: "down" };
    expect((await call(listHandler, "GET", { query: { account: OWNER } }))._getStatusCode()).toBe(503);
  });

  it("filters, searches and pages", async () => {
    const filtered = json(await call(listHandler, "GET", { query: { kind: "web_host", status: "unknown" } }));
    expect(filtered.assets.map((a: { id: string }) => a.id)).toEqual([SUB]);
    const search = json(await call(listHandler, "GET", { query: { q: "api" } }));
    expect(search.assets.map((a: { id: string }) => a.id)).toEqual([SUB]);
    const unassigned = json(await call(listHandler, "GET", { query: { responsible: "unassigned" } }));
    expect(unassigned.assets.map((a: { id: string }) => a.id)).toEqual([SUB]);
    const mine = json(await call(listHandler, "GET", { query: { responsible: "me" } }));
    expect(mine.assets).toEqual([]);
    const retired = json(await call(listHandler, "GET", { query: { status: "retired" } }));
    expect(retired.assets).toEqual([]);
    const crit = json(await call(listHandler, "GET", { query: { criticality: "high", environment: ["none", "staging"], internet_facing: "yes", seen_by: "easm", last_seen_before: "2099-01-01", sort: "last_seen" } }));
    expect(crit.assets).toEqual([]);
    expect(holder.db.ors.length).toBeGreaterThan(0);
    const page2 = json(await call(listHandler, "GET", { query: { cursor: encodeCursor({ s: null, l: "a", i: WEB }) } }));
    expect(page2.summary).toBeNull();
  });

  it("refuses a bad filter", async () => {
    const res = await call(listHandler, "GET", { query: { kind: "cloud" } });
    expect(res._getStatusCode()).toBe(400);
    expect(json(res).error).toBe("Invalid filter: kind.");
  });

  it("says the register isn't there yet before the migration, and hides other read errors", async () => {
    holder.db.failures.assets = { code: "42P01", message: "relation \"assets\" does not exist" };
    expect((await call(listHandler, "GET"))._getStatusCode()).toBe(503);
    holder.db.failures.assets = { message: "column secret_thing does not exist" };
    const res = await call(listHandler, "GET");
    expect(res._getStatusCode()).toBe(500);
    expect(JSON.stringify(json(res))).not.toContain("secret_thing");
  });
});

describe("GET /api/asset-register?format=csv", () => {
  const rows = (res: { _getData: () => string }) => res._getData().trimEnd().split("\r\n");

  it("downloads every match, past a thousand, with formulas neutralised", async () => {
    const base = holder.db.tables.assets[0];
    holder.db.tables.assets = Array.from({ length: 1001 }, (_, i) => ({ ...base, id: `99999999-0000-4000-8000-${String(i).padStart(12, "0")}`, label: `host-${String(i).padStart(4, "0")}.example`, asset_key: `host-${i}` }));
    holder.db.tables.assets[0].display_name = "=HYPERLINK(1)";
    const res = await call(listHandler, "GET", { query: { format: "csv" } });
    expect(res._getStatusCode()).toBe(200);
    expect(res.getHeader("Content-Type")).toBe("text/csv; charset=utf-8");
    expect(res.getHeader("Content-Disposition")).toBe('attachment; filename="asset-register.csv"');
    expect(res.getHeader("Cache-Control")).toBe("no-store");
    const lines = rows(res);
    expect(lines).toHaveLength(1002);
    expect(new Set(lines.map((l) => l.split(",")[0])).size).toBe(1002);
    expect(lines[0]).toBe("name,your_name,kind,owner,criticality,environment,internet_facing,whose,status,seen_by,first_seen,last_seen,last_penetration_test");
    expect(lines[1]).toContain("host-0000.example,'=HYPERLINK(1),Website host,admin@shop.example,Normal,,Yes,Not decided,Active");
    expect(auditMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "asset.exported", actorId: OWNER, ownerId: OWNER, metadata: expect.objectContaining({ count: 1001 }) }));
  });

  it("keeps the page's filters and never gives a team member the devices", async () => {
    expect(rows(await call(listHandler, "GET", { query: { format: "csv", status: "unknown" } }))).toHaveLength(2);
    as(VIEWER);
    const res = await call(listHandler, "GET", { query: { format: "csv", account: OWNER } });
    expect(res._getData()).not.toContain("Reception PC");
    expect(rows(res)).toHaveLength(3);
  });

  it("refuses another format and someone outside the team", async () => {
    expect((await call(listHandler, "GET", { query: { format: "xlsx" } }))._getStatusCode()).toBe(400);
    as(STRANGER);
    expect((await call(listHandler, "GET", { query: { format: "csv", account: OWNER } }))._getStatusCode()).toBe(404);
  });

  it("sends an error, never part of the list, when a page can't be read", async () => {
    holder.db.failures.assets = { message: "down" };
    const res = await call(listHandler, "GET", { query: { format: "csv" } });
    expect(res._getStatusCode()).toBe(500);
    expect(auditMock).not.toHaveBeenCalled();
  });
});

describe("GET /api/asset-register/[id]", () => {
  it("says when a website was last tested, and names the test only to the owner", async () => {
    Object.assign(holder.db.tables, {
      engagements: [{ id: "e1", owner: OWNER, reference: "ENG-1" }],
      engagement_reports: [{ id: "r1", engagement_id: "e1", owner: OWNER, status: "published", published_at: "2026-11-05T10:00:00Z" }],
      engagement_scope_hosts: [{ id: "s1", engagement_id: "e1", owner: OWNER, host: "shop.example", included: true, removed_at: null }],
      engagement_report_items: [],
    });
    expect(json(await call(itemHandler, "GET", { query: { id: WEB } })).last_test).toEqual({ on: "2026-11-05", retestedOn: null, reference: "ENG-1", engagementId: "e1" });
    const list = json(await call(listHandler, "GET")).assets as Array<{ id: string; last_test: unknown }>;
    expect(Object.fromEntries(list.map((a) => [a.id, a.last_test]))).toEqual({ [WEB]: { on: "2026-11-05", retestedOn: null }, [SUB]: null, [DEVICE]: null });
    as(ADMIN);
    expect(json(await call(itemHandler, "GET", { query: { id: WEB, account: OWNER } })).last_test).toEqual({ on: "2026-11-05", retestedOn: null });
  });

  it("shows the context, sources, history, what we know and what the caller may edit", async () => {
    const res = await call(itemHandler, "GET", { query: { id: WEB } });
    expect(res._getStatusCode()).toBe(200);
    const body = json(res);
    expect(body.asset.label).toBe("shop.example");
    expect(body.sources.map((s: { source: string }) => s.source)).toEqual(["monitored_target", "scan_inventory"]);
    expect(body.events).toHaveLength(1);
    expect(body.editable).toContain("criticality");
    expect(body.people.map((p: { email: string }) => p.email)).toContain("dev@shop.example");
    expect(body.known.host.openFindings.high).toBe(1);
  });

  it("shows a device's facts to the owner, and 404s a device for a team admin", async () => {
    const mine = json(await call(itemHandler, "GET", { query: { id: DEVICE } }));
    expect(mine.known.device).toMatchObject({ os_name: "Windows 11" });
    as(ADMIN);
    expect((await call(itemHandler, "GET", { query: { id: DEVICE, account: OWNER } }))._getStatusCode()).toBe(404);
  });

  it("gives a viewer nothing to edit and no people list", async () => {
    as(VIEWER);
    const body = json(await call(itemHandler, "GET", { query: { id: WEB, account: OWNER } }));
    expect(body.editable).toEqual([]);
    expect(body.people).toBeNull();
  });

  it("404s an unknown id and refuses a malformed one", async () => {
    expect((await call(itemHandler, "GET", { query: { id: "55555555-5555-4555-8555-555555555555" } }))._getStatusCode()).toBe(404);
    expect((await call(itemHandler, "GET", { query: { id: "nope" } }))._getStatusCode()).toBe(400);
    expect((await call(itemHandler, "DELETE", { query: { id: WEB } }))._getStatusCode()).toBe(405);
  });

  it("hides read errors", async () => {
    holder.db.failures.asset_events = { message: "boom" };
    expect((await call(itemHandler, "GET", { query: { id: WEB } }))._getStatusCode()).toBe(500);
  });
});

describe("PATCH /api/asset-register/[id]", () => {
  it("lets a team admin change criticality, mirrors it onto both monitored targets, and audits it", async () => {
    as(ADMIN);
    const res = await call(itemHandler, "PATCH", { query: { id: WEB, account: OWNER }, body: { criticality: "high", environment: "production" } });
    expect(res._getStatusCode()).toBe(200);
    const web = holder.db.tables.assets.find((a) => a.id === WEB)!;
    expect(web).toMatchObject({ criticality: "high", environment: "production", context_updated_by: ADMIN });
    expect(holder.db.tables.monitored_targets.map((t) => [t.criticality, t.environment])).toEqual([
      ["high", "production"],
      ["high", "production"],
    ]);
    expect(auditMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "asset.context_changed", actorId: ADMIN, resourceType: "asset", resourceId: WEB }));
    expect(holder.db.tables.asset_events.filter((e) => e.kind === "context_changed").map((e) => e.actor)).toEqual([ADMIN, ADMIN]);
  });

  it("refuses a viewer and a developer's criticality change, but lets a developer set notes and the responsible person", async () => {
    as(VIEWER);
    expect((await call(itemHandler, "PATCH", { query: { id: WEB, account: OWNER }, body: { notes: "x" } }))._getStatusCode()).toBe(403);
    as(DEV);
    expect((await call(itemHandler, "PATCH", { query: { id: WEB, account: OWNER }, body: { criticality: "high" } }))._getStatusCode()).toBe(403);
    const ok = await call(itemHandler, "PATCH", { query: { id: WEB, account: OWNER }, body: { notes: "Behind the VPN", responsible_user: DEV } });
    expect(ok._getStatusCode()).toBe(200);
    expect(holder.db.tables.assets.find((a) => a.id === WEB)).toMatchObject({ notes: "Behind the VPN", responsible_user: DEV });
  });

  it("refuses a responsible person outside the team, and bad bodies", async () => {
    expect((await call(itemHandler, "PATCH", { query: { id: WEB }, body: { responsible_user: STRANGER } }))._getStatusCode()).toBe(400);
    const bad = await call(itemHandler, "PATCH", { query: { id: WEB }, body: { criticality: "extreme" } });
    expect(bad._getStatusCode()).toBe(400);
    expect(json(bad).error).toMatch(/^criticality/);
  });

  it("retires and reactivates", async () => {
    await call(itemHandler, "PATCH", { query: { id: SUB }, body: { status: "retired" } });
    expect(holder.db.tables.assets.find((a) => a.id === SUB)).toMatchObject({ status: "retired", retired_by: OWNER });
    expect(auditMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "asset.retired" }));
    const res = await call(itemHandler, "PATCH", { query: { id: SUB }, body: { status: "active" } });
    expect(json(res)).toEqual({ ok: true, changed: true });
    expect(holder.db.tables.assets.find((a) => a.id === SUB)).toMatchObject({ status: "unknown", status_reason: "source_removed", retired_at: null });
  });

  it("marks a site as not to be tested, keeps the found-hosts list in step, and shows it", async () => {
    holder.db.tables.asset_inventory = [{ id: "inv-9", owner: OWNER, hostname: "api.shop.example", review_state: "accepted", notified_at: null }];
    const res = await call(itemHandler, "PATCH", { query: { id: SUB }, body: { ownership_mark: "excluded" } });
    expect(res._getStatusCode()).toBe(200);
    expect(holder.db.tables.asset_inventory[0]).toMatchObject({ review_state: "rejected" });
    expect(holder.db.tables.asset_inventory[0].notified_at).toBeTruthy();
    expect(auditMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "asset.ownership_changed", metadata: expect.objectContaining({ to: "excluded" }) }));
    expect(json(await call(itemHandler, "GET", { query: { id: SUB } }))).toMatchObject({ ownership: "excluded", asset: { ownership_set_by: OWNER } });
    const listed = json(await call(listHandler, "GET", { query: { ownership: "excluded" } }));
    expect(listed.assets.map((a: { id: string; ownership: string }) => [a.id, a.ownership])).toEqual([[SUB, "excluded"]]);
    await call(itemHandler, "PATCH", { query: { id: SUB }, body: { ownership_mark: "ours" } });
    expect(holder.db.tables.asset_inventory[0]).toMatchObject({ review_state: "accepted" });
  });

  it("won't put a monitored site off limits, or let anyone claim proof", async () => {
    const res = await call(itemHandler, "PATCH", { query: { id: WEB }, body: { ownership_mark: "third_party" } });
    expect(res._getStatusCode()).toBe(409);
    expect(json(res).error).toMatch(/Stop monitoring it first/);
    expect((await call(itemHandler, "PATCH", { query: { id: SUB }, body: { ownership_mark: "confirmed" } }))._getStatusCode()).toBe(400);
    as(DEV);
    expect((await call(itemHandler, "PATCH", { query: { id: SUB, account: OWNER }, body: { ownership_mark: "ours" } }))._getStatusCode()).toBe(403);
  });

  it("answers changed: false for a no-op", async () => {
    expect(json(await call(itemHandler, "PATCH", { query: { id: WEB }, body: {} }))).toEqual({ ok: true, changed: false });
  });

  it("says when the monitored sites list didn't update", async () => {
    holder.db.failures.monitored_targets = { message: "down" };
    const res = await call(itemHandler, "PATCH", { query: { id: WEB }, body: { criticality: "low" } });
    expect(res._getStatusCode()).toBe(500);
    expect(json(res).error).toMatch(/monitored sites list didn't update/);
  });

  it("hides a failed write", async () => {
    holder.db.failures.assets = { message: "boom" };
    expect((await call(itemHandler, "PATCH", { query: { id: WEB }, body: { notes: "x" } }))._getStatusCode()).toBe(500);
  });
});

describe("/api/asset-register/bulk", () => {
  const assetRow = (id: string) => holder.db.tables.assets.find((a) => a.id === id)!;
  const post = (body: unknown, query: Record<string, string> = {}) => call(bulkHandler, "POST", { body, query });

  it("changes every asset named, once each, with an audit row apiece, and says which needed nothing", async () => {
    const res = await post({ ids: [WEB, SUB, WEB], edit: { criticality: "high" } });
    expect(json(res).results).toEqual([{ id: WEB, ok: true, changed: true }, { id: SUB, ok: true, changed: true }]);
    expect([assetRow(WEB).criticality, assetRow(SUB).criticality]).toEqual(["high", "high"]);
    expect(holder.db.tables.monitored_targets.every((t) => t.criticality === "high")).toBe(true);
    expect(auditMock).toHaveBeenCalledTimes(2);
    // Choosing the value it already has confirms it (§4.2), which isn't worth an audit row.
    await post({ ids: [WEB], edit: { criticality: "high" } });
    expect(auditMock).toHaveBeenCalledTimes(2);
    expect(json(await post({ ids: [WEB], edit: { status: "active" } })).results).toEqual([{ id: WEB, ok: true, changed: false }]);
  });

  it("unassigns, retires and brings back", async () => {
    await post({ ids: [WEB, DEVICE], edit: { responsible_user: null, responsible_name: null } });
    expect(assetRow(WEB).responsible_user).toBeNull();
    expect(assetRow(DEVICE).responsible_name).toBeNull();
    await post({ ids: [WEB, SUB], edit: { status: "retired" } });
    expect(assetRow(SUB).status).toBe("retired");
    await post({ ids: [WEB], edit: { status: "active" } });
    expect(assetRow(WEB).status).toBe("active");
  });

  it("doesn't let another account's asset through, or stop at it", async () => {
    holder.db.tables.assets.push({ ...assetRow(SUB), id: MT1, owner: STRANGER });
    const res = await post({ ids: [MT1, SUB], edit: { environment: "test" } });
    expect(json(res).results).toEqual([{ id: MT1, ok: false, error: "Asset not found." }, { id: SUB, ok: true, changed: true }]);
    expect(assetRow(MT1).environment).toBeNull();
    as(STRANGER);
    expect((await post({ ids: [SUB], edit: { environment: "test" } }, { account: OWNER }))._getStatusCode()).toBe(404);
  });

  it("holds each role to what it may change, and hides devices from the team", async () => {
    as(VIEWER);
    expect((await post({ ids: [SUB], edit: { criticality: "high" } }, { account: OWNER }))._getStatusCode()).toBe(403);
    expect((await call(bulkHandler, "GET", { query: { account: OWNER } }))._getStatusCode()).toBe(403);
    as(DEV);
    expect(json(await call(bulkHandler, "GET", { query: { account: OWNER } })).editable).toEqual(["responsible", "display_name", "notes"]);
    const refused = json(await post({ ids: [SUB], edit: { criticality: "high" } }, { account: OWNER }));
    expect(refused.results[0]).toMatchObject({ ok: false, error: expect.stringContaining("can't change criticality") });
    const mine = json(await post({ ids: [SUB, DEVICE], edit: { responsible_user: DEV } }, { account: OWNER }));
    expect(mine.results.map((r: { ok: boolean }) => r.ok)).toEqual([true, false]);
    expect(json(await post({ ids: [SUB], edit: { responsible_user: STRANGER } }, { account: OWNER })).results[0].ok).toBe(false);
  });

  it("refuses an empty change, a field for one asset only, too many ids and the usual", async () => {
    for (const body of [{ ids: [SUB], edit: {} }, { ids: [SUB], edit: { notes: "x" } }, { ids: [], edit: { status: "retired" } }, { ids: Array(26).fill(SUB), edit: { status: "retired" } }, { ids: ["x"], edit: { status: "retired" } }]) {
      expect((await post(body))._getStatusCode(), JSON.stringify(body).slice(0, 60)).toBe(400);
    }
    expect((await call(bulkHandler, "PATCH"))._getStatusCode()).toBe(405);
    authMock.mockResolvedValue(null);
    expect((await post({}))._getStatusCode()).toBe(401);
    as(OWNER);
    rateMock.mockResolvedValue({ allowed: false, retryAfterSeconds: 9 });
    expect((await post({}))._getStatusCode()).toBe(429);
  });

  it("reports a database failure instead of a change", async () => {
    holder.db.failures.assets = { message: "down" };
    expect(json(await post({ ids: [SUB], edit: { criticality: "low" } })).results[0]).toMatchObject({ ok: false, error: expect.stringContaining("couldn't be saved") });
    holder.db.failures = { teams: { message: "down" } };
    expect((await call(bulkHandler, "GET"))._getStatusCode()).toBe(500);
  });
});

describe("/api/asset-register/site", () => {
  it("saves a monitored site's criticality through the register, and both places agree", async () => {
    const res = await call(siteHandler, "PUT", { body: { monitoredTargetId: MT1, criticality: "low", environment: "staging" } });
    expect(res._getStatusCode()).toBe(200);
    expect(holder.db.tables.assets.find((a) => a.id === WEB)).toMatchObject({ criticality: "low", environment: "staging", context_updated_by: OWNER });
    expect(holder.db.tables.monitored_targets.every((t) => t.criticality === "low" && t.environment === "staging")).toBe(true);
  });

  it("works with the register's page switched off", async () => {
    delete process.env.ASSET_REGISTER_ENABLED;
    expect((await call(siteHandler, "PUT", { body: { monitoredTargetId: MT1, criticality: "high", environment: null } }))._getStatusCode()).toBe(200);
  });

  it("lets a team admin save, but not a developer or a viewer", async () => {
    as(ADMIN);
    expect((await call(siteHandler, "PUT", { body: { monitoredTargetId: MT1, criticality: "high", environment: null } }))._getStatusCode()).toBe(200);
    as(DEV);
    expect((await call(siteHandler, "PUT", { body: { monitoredTargetId: MT1, criticality: "low", environment: null } }))._getStatusCode()).toBe(403);
    as(VIEWER);
    expect((await call(siteHandler, "PUT", { body: { monitoredTargetId: MT1, criticality: "low", environment: null } }))._getStatusCode()).toBe(403);
    as(STRANGER);
    expect((await call(siteHandler, "PUT", { body: { monitoredTargetId: MT1, criticality: "low", environment: null } }))._getStatusCode()).toBe(404);
  });

  it("creates the host's asset first when the back-fill hasn't run", async () => {
    holder.db.tables.assets = [];
    holder.db.tables.asset_sources = [];
    const res = await call(siteHandler, "PUT", { body: { monitoredTargetId: MT1, criticality: "high", environment: null } });
    expect(res._getStatusCode()).toBe(200);
    expect(holder.db.tables.assets).toEqual([expect.objectContaining({ asset_key: "shop.example", criticality: "high" })]);
  });

  it("writes the site list alone before the register's migration", async () => {
    holder.db.failures.assets = { code: "42P01", message: "relation does not exist" };
    const res = await call(siteHandler, "PUT", { body: { monitoredTargetId: MT1, criticality: "high", environment: "test" } });
    expect(res._getStatusCode()).toBe(200);
    expect(holder.db.tables.monitored_targets.every((t) => t.criticality === "high")).toBe(true);
    expect(auditMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "asset.context_changed", resourceType: "monitored_target" }));
  });

  it("refuses bad input and unknown sites", async () => {
    expect((await call(siteHandler, "PUT", { body: { monitoredTargetId: MT1, criticality: "max" } }))._getStatusCode()).toBe(400);
    expect((await call(siteHandler, "PUT", { body: { monitoredTargetId: "55555555-5555-4555-8555-555555555555", criticality: "low", environment: null } }))._getStatusCode()).toBe(404);
    expect((await call(siteHandler, "GET"))._getStatusCode()).toBe(405);
  });

  it("brings a host up to date after a site is added or removed", async () => {
    holder.db.tables.monitored_targets.push({ id: "mt-new", owner: OWNER, target_url: "https://new.example", criticality: "normal", environment: null });
    const res = await call(siteHandler, "POST", { body: { targetUrl: "https://new.example/" } });
    expect(json(res)).toEqual({ ok: true, synced: true });
    expect(holder.db.tables.assets.some((a) => a.asset_key === "new.example")).toBe(true);
    expect((await call(siteHandler, "POST", { body: { targetUrl: "" } }))._getStatusCode()).toBe(400);
  });

  it("is rate limited and needs a caller", async () => {
    rateMock.mockResolvedValue({ allowed: false, retryAfterSeconds: 9 });
    expect((await call(siteHandler, "POST", { body: { targetUrl: "https://a.example" } }))._getStatusCode()).toBe(429);
    authMock.mockResolvedValue(null);
    expect((await call(siteHandler, "PUT", { body: {} }))._getStatusCode()).toBe(401);
  });
});
