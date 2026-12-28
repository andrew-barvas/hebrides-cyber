// @vitest-environment node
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
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: authMock, supabaseAdmin: { from: (t: string) => holder.db.client.from(t) } }));
vi.mock("@/lib/planAccess", async (orig) => ({ ...(await orig<typeof import("@/lib/planAccess")>()), planGate: gateMock }));
vi.mock("@/lib/audit", () => ({ logAuditEvent: auditMock }));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: rateMock }));

import { createFakeDb } from "@/lib/assetRegister/testFakeDb";
import handler from "@/pages/api/asset-register/import";

const OWNER = "aaaaaaaa-0000-4000-8000-000000000001";
const DEV = "cccccccc-0000-4000-8000-000000000003";
const VIEWER = "dddddddd-0000-4000-8000-000000000004";
const STRANGER = "eeeeeeee-0000-4000-8000-000000000005";
const WEB = "11111111-1111-4111-8111-111111111111";

const file = (text: string, fileName = "list.csv") => ({ fileName, dataUrl: `data:text/csv;base64,${Buffer.from(text).toString("base64")}` });
async function call(body: unknown, query: Record<string, string> = {}, method: RequestMethod = "POST") {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query, body: body as Record<string, unknown> });
  await handler(req, res);
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  return { status: res._getStatusCode(), body: res._getJSONData() as any };
}
const as = (id: string) => authMock.mockResolvedValue({ ownerId: id });
const web = () => holder.db.tables.assets.find((a) => a.id === WEB)!;

/** Read the file, then save every row that would change something, as the page does. */
async function importAll(text: string) {
  const seen = await call(file(text));
  expect(seen.status).toBe(200);
  const rows = seen.body.rows.filter((r: { outcome: string }) => r.outcome === "add" || r.outcome === "update").map((r: { row: unknown }) => r.row);
  return { outcomes: seen.body.rows.map((r: { outcome: string }) => r.outcome), saved: rows.length ? await call({ rows }) : null };
}

beforeEach(() => {
  holder.db = createFakeDb({
    teams: [{ id: "team-1", owner_id: OWNER }],
    team_members: [{ team_id: "team-1", user_id: DEV, role: "developer" }, { team_id: "team-1", user_id: VIEWER, role: "member" }],
    users: [{ id: OWNER, email: "owner@shop.example" }],
    monitored_targets: [{ id: "mt-1", owner: OWNER, target_url: "https://shop.example", criticality: "normal", environment: null }],
    assets: [
      { id: WEB, owner: OWNER, kind: "web_host", asset_key: "shop.example", label: "shop.example", display_name: null, criticality: "normal", environment: null, internet_facing_manual: null, internet_facing_note: null, ownership_mark: null, status: "active", status_reason: "seen", responsible_user: null, responsible_name: null, notes: null },
      { id: "22222222-2222-4222-8222-222222222222", owner: STRANGER, kind: "web_host", asset_key: "theirs.example", label: "theirs.example", display_name: null, criticality: "normal", environment: null, status: "active", notes: null },
    ],
    asset_sources: [],
    asset_events: [],
    kit_items: [],
  });
  process.env.ASSET_REGISTER_ENABLED = "true";
  as(OWNER);
  gateMock.mockReset().mockResolvedValue("ok");
  auditMock.mockReset();
  rateMock.mockReset().mockResolvedValue({ allowed: true, retryAfterSeconds: 0 });
  vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => {
  delete process.env.ASSET_REGISTER_ENABLED;
  vi.restoreAllMocks();
});

const LIST = "Name,Kind,Criticality,Notes,Quantity\nshop.example,,High,Main shop,\nOffice NAS,Office kit,High,In the cupboard,2\nother.example,,High,,\n";

describe("POST /api/asset-register/import", () => {
  it("saves nothing while showing what would change", async () => {
    const before = JSON.stringify(holder.db.tables);
    const r = await call(file(LIST));
    expect(r.body.rows.map((x: { outcome: string }) => x.outcome)).toEqual(["update", "add", "problem"]);
    expect(JSON.stringify(holder.db.tables)).toBe(before);
    expect(auditMock).not.toHaveBeenCalled();
  });

  it("saves the rows with history and audit, and importing the same list again changes nothing", async () => {
    const first = await importAll(LIST);
    expect(first.saved?.body.results.map((r: { outcome: string }) => r.outcome)).toEqual(["updated", "added"]);
    expect(web()).toMatchObject({ criticality: "high", notes: "Main shop" });
    expect(holder.db.tables.monitored_targets[0]).toMatchObject({ criticality: "high" });
    expect(holder.db.tables.kit_items).toEqual([expect.objectContaining({ owner: OWNER, label: "Office NAS", other_name: "Office NAS", quantity: 2 })]);
    expect(holder.db.tables.assets.find((a) => a.kind === "kit_item")).toMatchObject({ label: "Office NAS", criticality: "high", notes: "In the cupboard" });
    expect(auditMock.mock.calls.map((c) => c[1].action)).toEqual(expect.arrayContaining(["asset.context_changed", "kit_item.created"]));

    auditMock.mockClear();
    const before = JSON.stringify(holder.db.tables);
    const second = await importAll(LIST);
    expect(second).toEqual({ outcomes: ["same", "same", "problem"], saved: null });
    // Even if the page sent them again.
    await call({ rows: (await call(file(LIST))).body.rows.map((r: { row: unknown }) => r.row) });
    expect(JSON.stringify(holder.db.tables)).toBe(before);
    expect(auditMock).not.toHaveBeenCalled();
  });

  it("never matches or changes another account's asset", async () => {
    const r = await importAll("Name,Notes\ntheirs.example,mine now\n");
    expect(r.outcomes).toEqual(["problem"]);
    as(STRANGER);
    expect((await call(file(LIST), { account: OWNER })).status).toBe(404);
    expect(web().notes).toBeNull();
  });

  it("refuses a viewer, and holds a developer to what they may edit even when the page is skipped", async () => {
    as(VIEWER);
    expect((await call(file(LIST), { account: OWNER })).status).toBe(403);
    as(DEV);
    const seen = await call(file(LIST), { account: OWNER });
    expect(seen.body.rows.map((x: { outcome: string }) => x.outcome)).toEqual(["problem", "problem", "problem"]);
    const saved = await call({ rows: seen.body.rows.map((r: { row: unknown }) => r.row) }, { account: OWNER });
    expect(saved.body.results.every((r: { outcome: string }) => r.outcome === "problem")).toBe(true);
    expect(web().criticality).toBe("normal");
    expect(holder.db.tables.kit_items).toEqual([]);
  });

  it("answers the usual refusals", async () => {
    expect((await call({}, {}, "GET")).status).toBe(405);
    expect((await call({ rows: [] })).status).toBe(400);
    expect((await call({ rows: Array.from({ length: 26 }, () => ({})) })).status).toBe(400);
    expect((await call(file(LIST, "list.pdf"))).status).toBe(400);
    expect((await call({ fileName: "a.csv", dataUrl: "!!" })).status).toBe(400);
    expect((await call(file("not a zip", "a.xlsx"))).status).toBe(400);
    expect((await call(file("Thing\nx\n"))).status).toBe(400);
    rateMock.mockResolvedValue({ allowed: false, retryAfterSeconds: 9 });
    expect((await call(file(LIST))).status).toBe(429);
    rateMock.mockResolvedValue({ allowed: true });
    authMock.mockResolvedValue(null);
    expect((await call(file(LIST))).status).toBe(401);
    as(OWNER);
    delete process.env.ASSET_REGISTER_ENABLED;
    expect((await call(file(LIST))).status).toBe(404);
  });

  it("won't compare with part of the register", async () => {
    gateMock.mockImplementation(async (_sb: unknown, _o: string, tier: string) => (tier === "basic" ? "ok" : "error"));
    expect((await call(file(LIST))).status).toBe(503);
    gateMock.mockResolvedValue("ok");
    for (const table of ["assets", "kit_items", "teams"]) {
      holder.db.failures = { [table]: { message: "down" } };
      expect((await call(file(LIST))).status, table).toBe(500);
    }
  });

  it("says which rows a database failure stopped", async () => {
    const { rows } = (await call(file(LIST))).body;
    const from = holder.db.client.from.bind(holder.db.client);
    vi.spyOn(holder.db.client, "from").mockImplementation(((t: string) => {
      const q = from(t) as unknown as Record<string, unknown>;
      const broken = { eq: () => broken, select: () => broken, single: async () => ({ data: null, error: { message: "down" } }), then: (ok: (v: unknown) => void) => ok({ data: null, error: { message: "down" } }) };
      if (t === "assets") q.update = () => broken;
      if (t === "kit_items") q.insert = () => broken;
      return q;
    }) as never);
    const saved = await call({ rows: rows.map((r: { row: unknown }) => r.row) });
    expect(saved.body.results.slice(0, 2)).toEqual([expect.objectContaining({ line: 2, outcome: "problem", reason: expect.stringContaining("couldn't be saved") }), expect.objectContaining({ line: 3, outcome: "problem" })]);
  });
});
