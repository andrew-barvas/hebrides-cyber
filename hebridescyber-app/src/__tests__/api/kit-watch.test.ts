import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import type { FakeCall, FakeResult } from "@/lib/kitWatch/testFixtures";

const { authMock, gateMock, auditMock, rateMock, checkMock, viewMock, ownedMock, state } = vi.hoisted(() => ({
  authMock: vi.fn(),
  gateMock: vi.fn(),
  auditMock: vi.fn(),
  rateMock: vi.fn(),
  checkMock: vi.fn(),
  viewMock: vi.fn(),
  ownedMock: vi.fn(),
  state: { respond: (() => ({})) as (c: FakeCall) => FakeResult, calls: [] as FakeCall[] },
}));

vi.mock("@/lib/apiAuth", async () => {
  const { fakeSupabase } = await import("@/lib/kitWatch/testFixtures");
  const client = {
    from: (table: string) => {
      const f = fakeSupabase((c) => {
        state.calls.push(c);
        return state.respond(c);
      });
      return f.client.from(table);
    },
  };
  return { authenticateApiRequest: authMock, supabaseAdmin: client };
});
vi.mock("@/lib/planAccess", async (orig) => ({ ...(await orig<typeof import("@/lib/planAccess")>()), planGate: gateMock }));
vi.mock("@/lib/audit", () => ({ logAuditEvent: auditMock }));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: rateMock }));
vi.mock("@/lib/scanners/threatIntel", async (orig) => ({ ...(await orig<typeof import("@/lib/scanners/threatIntel")>()), loadKev: vi.fn(async () => new Map()) }));
vi.mock("@/lib/kitWatch/service", async (orig) => ({
  ...(await orig<typeof import("@/lib/kitWatch/service")>()),
  checkItemNow: checkMock,
  loadKitView: viewMock,
  loadOwnedItem: ownedMock,
  requestDeps: vi.fn(async () => ({ kev: new Map(), openIndexStore: vi.fn(), now: new Date() })),
}));

import listHandler from "@/pages/api/kit-watch/index";
import itemHandler from "@/pages/api/kit-watch/[id]";
import alertHandler from "@/pages/api/kit-watch/alerts/[id]";

// node-mocks-http types the body as unknown here; the tests read fields off it.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const json = (r: { _getJSONData: () => unknown }) => r._getJSONData() as any;


const OWNER = "aaaaaaaa-0000-4000-8000-000000000001";
const ITEM_ID = "11111111-1111-4111-8111-111111111111";
const ALERT_ID = "22222222-2222-4222-8222-222222222222";

const itemRow = (over: Record<string, unknown> = {}) => ({
  id: ITEM_ID,
  owner: OWNER,
  catalogue_id: "fortinet-fortigate",
  other_name: null,
  label: null,
  model: null,
  version: "7.2.4",
  quantity: 1,
  notes: null,
  created_at: "2026-11-01T00:00:00Z",
  updated_at: "2026-11-01T00:00:00Z",
  version_updated_at: null,
  check_status: "checked",
  check_note: null,
  checked_at: null,
  eol: null,
  eol_notified_at: null,
  ...over,
});

const view = (items: unknown[] = []) => ({ enabled: true, items, devices: { total: 0, groups: [] }, evidence: { itemsTracked: items.length }, kevAvailable: true });

function call(handler: (req: NextApiRequest, res: NextApiResponse) => unknown, method: RequestMethod, body?: unknown, query: Record<string, string> = {}) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body: body as Record<string, unknown>, query });
  return Promise.resolve(handler(req, res)).then(() => res);
}

beforeEach(() => {
  authMock.mockReset().mockResolvedValue({ ownerId: OWNER, via: "session" });
  gateMock.mockReset().mockResolvedValue("ok");
  auditMock.mockReset();
  rateMock.mockReset().mockResolvedValue({ allowed: true, retryAfterSeconds: 0 });
  checkMock.mockReset().mockImplementation(async (_db: unknown, item: unknown) => ({ item, error: null }));
  viewMock.mockReset().mockResolvedValue(view([{ id: ITEM_ID, name: "FortiGate" }]));
  ownedMock.mockReset().mockResolvedValue({ item: itemRow(), error: null });
  state.calls = [];
  state.respond = (c) => {
    if (c.op === "select" && c.options) return { count: 0 };
    if (c.table === "kit_items") return { data: itemRow() };
    if (c.table === "emerging_threat_alerts" && c.op === "select") return { data: { id: ALERT_ID, kit_item_id: ITEM_ID, matched_at: "2026-11-20T00:00:00Z" } };
    return {};
  };
});

describe("access", () => {
  it.each([
    ["list", listHandler, "GET", {}],
    ["item", itemHandler, "PATCH", { id: ITEM_ID }],
    ["alert", alertHandler, "PATCH", { id: ALERT_ID }],
  ] as const)("%s: 401 without a session, 403 with an API key, 403 below Pro, 500 on a failed plan lookup", async (_n, handler, method, query) => {
    authMock.mockResolvedValueOnce(null);
    expect((await call(handler, method, {}, query))._getStatusCode()).toBe(401);
    authMock.mockResolvedValueOnce({ ownerId: OWNER, via: "key" });
    expect((await call(handler, method, {}, query))._getStatusCode()).toBe(403);
    gateMock.mockResolvedValueOnce("denied");
    const denied = await call(handler, method, { patchedOn: null, version: "1" }, query);
    expect(denied._getStatusCode()).toBe(403);
    expect(json(denied).code).toBe("plan_required");
    gateMock.mockResolvedValueOnce("error");
    const failed = await call(handler, method, { patchedOn: null, version: "1" }, query);
    expect(failed._getStatusCode()).toBe(500);
    expect(json(failed).error).toBe("Could not check your plan. Try again.");
    expect(gateMock).toHaveBeenCalledWith(expect.anything(), OWNER, "pro");
  });

  it("rejects other methods", async () => {
    expect((await call(listHandler, "PUT"))._getStatusCode()).toBe(405);
    expect((await call(itemHandler, "GET", undefined, { id: ITEM_ID }))._getStatusCode()).toBe(405);
    expect((await call(alertHandler, "POST", undefined, { id: ALERT_ID }))._getStatusCode()).toBe(405);
  });

  it("rejects ids that aren't uuids", async () => {
    expect((await call(itemHandler, "PATCH", { version: "1" }, { id: "nope" }))._getStatusCode()).toBe(400);
    expect((await call(alertHandler, "PATCH", { patchedOn: null }, { id: "nope" }))._getStatusCode()).toBe(400);
  });
});

describe("GET /api/kit-watch", () => {
  it("returns the view with the catalogue and categories", async () => {
    const res = await call(listHandler, "GET");
    expect(res._getStatusCode()).toBe(200);
    const body = json(res);
    expect(body.enabled).toBe(true);
    expect(body.catalogue.length).toBeGreaterThanOrEqual(40);
    expect(body.categories[0]).toEqual({ id: "firewall_vpn", label: "Firewall or VPN" });
    expect(viewMock).toHaveBeenCalledWith(expect.anything(), OWNER, expect.any(Map), expect.any(Date));
  });

  it("hides database detail on an unexpected error", async () => {
    viewMock.mockRejectedValueOnce({ message: 'relation "kit_items" permission denied' });
    const res = await call(listHandler, "GET");
    expect(res._getStatusCode()).toBe(500);
    expect(JSON.stringify(json(res))).not.toContain("kit_items");
  });
});

describe("POST /api/kit-watch", () => {
  it("saves a catalogue item, checks it straight away and audits it", async () => {
    const res = await call(listHandler, "POST", { catalogueId: "fortinet-fortigate", version: " 7.2.4 ", label: "", quantity: 2 });
    expect(res._getStatusCode()).toBe(201);
    expect(json(res).item).toEqual({ id: ITEM_ID, name: "FortiGate" });
    const insert = state.calls.find((c) => c.op === "insert")!;
    expect(insert.values).toMatchObject({ owner: OWNER, catalogue_id: "fortinet-fortigate", other_name: null, version: "7.2.4", label: null, quantity: 2, created_by: OWNER });
    expect((insert.values as Record<string, unknown>).version_updated_at).toEqual(expect.any(String));
    expect(checkMock).toHaveBeenCalledTimes(1);
    expect(auditMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "kit_item.created", resourceType: "kit_item", resourceId: ITEM_ID }));
  });

  it("saves a free-text item for mapping later", async () => {
    const res = await call(listHandler, "POST", { otherName: "Buffalo LinkStation 220" });
    expect(res._getStatusCode()).toBe(201);
    expect(state.calls.find((c) => c.op === "insert")!.values).toMatchObject({ catalogue_id: null, other_name: "Buffalo LinkStation 220", version_updated_at: null, quantity: 1 });
  });

  it("falls back to the bare item when the view can't be reloaded, and survives a deferred check", async () => {
    viewMock.mockRejectedValueOnce(new Error("x"));
    checkMock.mockResolvedValueOnce({ item: itemRow({ check_status: "pending" }), error: "KEV feed unavailable" });
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    const res = await call(listHandler, "POST", { catalogueId: "synology-dsm" });
    expect(res._getStatusCode()).toBe(201);
    expect(json(res).item).toMatchObject({ id: ITEM_ID, checkStatus: "pending" });
    expect(warn).toHaveBeenCalled();
    warn.mockRestore();
  });

  it.each([
    [{}, "Pick an item"],
    [{ catalogueId: "not-in-catalogue" }, "Pick an item"],
    [{ catalogueId: "BAD ID" }, "catalogue"],
    [{ catalogueId: "synology-dsm", version: "x".repeat(61) }, "60 characters"],
    [{ catalogueId: "synology-dsm", quantity: 0 }, ""],
  ])("rejects %j", async (body, message) => {
    const res = await call(listHandler, "POST", body);
    expect(res._getStatusCode()).toBe(400);
    expect(JSON.stringify(json(res))).toContain(message);
  });

  it("rate-limits saves", async () => {
    rateMock.mockResolvedValueOnce({ allowed: false, retryAfterSeconds: 60 });
    const res = await call(listHandler, "POST", { catalogueId: "synology-dsm" });
    expect(res._getStatusCode()).toBe(429);
    expect(res._getHeaders()["retry-after"]).toBe("60");
  });

  it("caps the number of items", async () => {
    state.respond = (c) => (c.options ? { count: 200 } : {});
    const res = await call(listHandler, "POST", { catalogueId: "synology-dsm" });
    expect(res._getStatusCode()).toBe(400);
    expect(json(res).error).toMatch(/up to 200 items/);
  });

  it("answers 503 before migration 088 and hides other database errors", async () => {
    state.respond = () => ({ error: { code: "42P01", message: "relation kit_items does not exist" } });
    expect((await call(listHandler, "POST", { catalogueId: "synology-dsm" }))._getStatusCode()).toBe(503);
    state.respond = (c) => (c.options ? { error: { message: "count failed on kit_items" } } : {});
    const res = await call(listHandler, "POST", { catalogueId: "synology-dsm" });
    expect(res._getStatusCode()).toBe(500);
    expect(JSON.stringify(json(res))).not.toContain("kit_items");
    state.respond = (c) => (c.options ? { count: 0 } : c.op === "insert" ? { error: { code: "42P01", message: "x" } } : {});
    expect((await call(listHandler, "POST", { catalogueId: "synology-dsm" }))._getStatusCode()).toBe(503);
    state.respond = (c) => (c.options ? { count: 0 } : c.op === "insert" ? { error: { message: "insert failed on kit_items" } } : {});
    expect((await call(listHandler, "POST", { catalogueId: "synology-dsm" }))._getStatusCode()).toBe(500);
  });
});

describe("PATCH /api/kit-watch/[id]", () => {
  it("updates only the fields sent, re-checks a new version and audits", async () => {
    const res = await call(itemHandler, "PATCH", { version: "7.4.4" }, { id: ITEM_ID });
    expect(res._getStatusCode()).toBe(200);
    const update = state.calls.find((c) => c.op === "update")!;
    expect(Object.keys(update.values as object).sort()).toEqual(["updated_at", "version", "version_updated_at"]);
    expect(update.filters).toEqual(expect.arrayContaining([["eq", "id", ITEM_ID], ["eq", "owner", OWNER]]));
    expect(checkMock).toHaveBeenCalledTimes(1);
    expect(auditMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "kit_item.updated", metadata: { fields: ["version"] } }));
  });

  it("doesn't re-check a label change, and clears a field sent empty", async () => {
    const res = await call(itemHandler, "PATCH", { label: "", notes: "by the till" }, { id: ITEM_ID });
    expect(res._getStatusCode()).toBe(200);
    expect(state.calls.find((c) => c.op === "update")!.values).toMatchObject({ label: null, notes: "by the till" });
    expect(checkMock).not.toHaveBeenCalled();
  });

  it("maps a free-text item to a catalogue entry", async () => {
    ownedMock.mockResolvedValueOnce({ item: itemRow({ catalogue_id: null, other_name: "Fortigate 60F" }), error: null });
    const res = await call(itemHandler, "PATCH", { catalogueId: "fortinet-fortigate" }, { id: ITEM_ID });
    expect(res._getStatusCode()).toBe(200);
    expect(checkMock).toHaveBeenCalled();
  });

  it("refuses to leave an item with no name, or nothing to change", async () => {
    ownedMock.mockResolvedValueOnce({ item: itemRow({ other_name: null }), error: null });
    expect((await call(itemHandler, "PATCH", { catalogueId: null }, { id: ITEM_ID }))._getStatusCode()).toBe(400);
    expect((await call(itemHandler, "PATCH", {}, { id: ITEM_ID }))._getStatusCode()).toBe(400);
    expect((await call(itemHandler, "PATCH", { catalogueId: "nope-not-here" }, { id: ITEM_ID }))._getStatusCode()).toBe(400);
  });

  it("is 404 for another owner's item, 503 before 088, 500 otherwise", async () => {
    ownedMock.mockResolvedValueOnce({ item: null, error: null });
    expect((await call(itemHandler, "PATCH", { version: "1" }, { id: ITEM_ID }))._getStatusCode()).toBe(404);
    ownedMock.mockResolvedValueOnce({ item: null, error: { code: "42P01", message: "x" } });
    expect((await call(itemHandler, "PATCH", { version: "1" }, { id: ITEM_ID }))._getStatusCode()).toBe(503);
    ownedMock.mockResolvedValueOnce({ item: null, error: { message: "x" } });
    expect((await call(itemHandler, "PATCH", { version: "1" }, { id: ITEM_ID }))._getStatusCode()).toBe(500);
    state.respond = (c) => (c.op === "update" ? { error: { message: "update failed" } } : {});
    expect((await call(itemHandler, "PATCH", { version: "1" }, { id: ITEM_ID }))._getStatusCode()).toBe(500);
    state.respond = () => ({ data: null });
    expect((await call(itemHandler, "PATCH", { version: "1" }, { id: ITEM_ID }))._getStatusCode()).toBe(404);
  });

  it("re-checks a pending item even when only the label changed, and falls back without a view", async () => {
    state.respond = () => ({ data: itemRow({ check_status: "pending" }) });
    viewMock.mockRejectedValueOnce(new Error("x"));
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    checkMock.mockResolvedValueOnce({ item: itemRow(), error: "deferred" });
    const res = await call(itemHandler, "PATCH", { label: "Shop router" }, { id: ITEM_ID });
    expect(res._getStatusCode()).toBe(200);
    expect(json(res).item.id).toBe(ITEM_ID);
    expect(checkMock).toHaveBeenCalled();
    warn.mockRestore();
  });
});

describe("DELETE /api/kit-watch/[id]", () => {
  it("deletes the owner's item and audits", async () => {
    const res = await call(itemHandler, "DELETE", undefined, { id: ITEM_ID });
    expect(res._getStatusCode()).toBe(200);
    const del = state.calls.find((c) => c.op === "delete")!;
    expect(del.filters).toEqual(expect.arrayContaining([["eq", "owner", OWNER]]));
    expect(auditMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "kit_item.deleted" }));
  });

  it("is 404, 503 or 500 as appropriate", async () => {
    state.respond = () => ({ data: null });
    expect((await call(itemHandler, "DELETE", undefined, { id: ITEM_ID }))._getStatusCode()).toBe(404);
    state.respond = () => ({ error: { code: "42P01", message: "x" } });
    expect((await call(itemHandler, "DELETE", undefined, { id: ITEM_ID }))._getStatusCode()).toBe(503);
    state.respond = () => ({ error: { message: "x" } });
    expect((await call(itemHandler, "DELETE", undefined, { id: ITEM_ID }))._getStatusCode()).toBe(500);
  });
});

describe("PATCH /api/kit-watch/alerts/[id]", () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-12-03T12:00:00Z"));
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it("records the update date and note as patch evidence", async () => {
    const res = await call(alertHandler, "PATCH", { patchedOn: "2026-11-28", note: "IT provider updated it" }, { id: ALERT_ID });
    expect(res._getStatusCode()).toBe(200);
    const update = state.calls.find((c) => c.table === "emerging_threat_alerts" && c.op === "update")!;
    expect(update.values).toEqual({ patched_on: "2026-11-28", resolution_note: "IT provider updated it", resolved_at: "2026-12-03T12:00:00.000Z", resolved_by: OWNER });
    expect(update.filters).toEqual(expect.arrayContaining([["eq", "owner", OWNER]]));
    expect(checkMock).not.toHaveBeenCalled();
    expect(auditMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "kit_alert.resolved", metadata: { patched_on: "2026-11-28", version_changed: false } }));
  });

  it("updates the item's version too, and re-checks it", async () => {
    const res = await call(alertHandler, "PATCH", { patchedOn: "2026-12-01", version: "7.2.9" }, { id: ALERT_ID });
    expect(res._getStatusCode()).toBe(200);
    const versionUpdate = state.calls.find((c) => c.table === "kit_items" && c.op === "update")!;
    expect(versionUpdate.values).toMatchObject({ version: "7.2.9" });
    expect(checkMock).toHaveBeenCalledTimes(1);
  });

  it("undoes the mark", async () => {
    const res = await call(alertHandler, "PATCH", { patchedOn: null }, { id: ALERT_ID });
    expect(res._getStatusCode()).toBe(200);
    expect(state.calls.find((c) => c.op === "update")!.values).toEqual({ patched_on: null, resolution_note: null, resolved_at: null, resolved_by: null });
    expect(auditMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "kit_alert.reopened" }));
  });

  it.each([
    [{ patchedOn: "2026-12-04" }, "future"],
    [{ patchedOn: "2026-11-19" }, "before the alert"],
    [{ patchedOn: "28/11/2026" }, "YYYY-MM-DD"],
    [{ patchedOn: "2026-02-31" }, "real date"],
    [{}, ""],
  ])("rejects %j", async (body, message) => {
    const res = await call(alertHandler, "PATCH", body, { id: ALERT_ID });
    expect(res._getStatusCode()).toBe(400);
    expect(JSON.stringify(json(res))).toContain(message);
  });

  it("is 404 for an alert that isn't the owner's kit alert, 503 before 088, 500 otherwise", async () => {
    state.respond = () => ({ data: null });
    expect((await call(alertHandler, "PATCH", { patchedOn: null }, { id: ALERT_ID }))._getStatusCode()).toBe(404);
    state.respond = () => ({ error: { code: "42703", message: "x" } });
    expect((await call(alertHandler, "PATCH", { patchedOn: null }, { id: ALERT_ID }))._getStatusCode()).toBe(503);
    state.respond = () => ({ error: { message: "x" } });
    expect((await call(alertHandler, "PATCH", { patchedOn: null }, { id: ALERT_ID }))._getStatusCode()).toBe(500);
    state.respond = (c) => (c.op === "select" ? { data: { id: ALERT_ID, kit_item_id: ITEM_ID, matched_at: "2026-11-20T00:00:00Z" } } : { error: { message: "x" } });
    expect((await call(alertHandler, "PATCH", { patchedOn: null }, { id: ALERT_ID }))._getStatusCode()).toBe(500);
  });

  it("handles a missing item, a failed item read, a failed version save, and a view that won't load", async () => {
    ownedMock.mockResolvedValueOnce({ item: null, error: null });
    expect((await call(alertHandler, "PATCH", { patchedOn: null }, { id: ALERT_ID }))._getStatusCode()).toBe(404);
    ownedMock.mockResolvedValueOnce({ item: null, error: { message: "x" } });
    expect((await call(alertHandler, "PATCH", { patchedOn: null }, { id: ALERT_ID }))._getStatusCode()).toBe(500);
    state.respond = (c) => (c.table === "emerging_threat_alerts" && c.op === "select" ? { data: { id: ALERT_ID, kit_item_id: ITEM_ID, matched_at: "2026-11-20T00:00:00Z" } } : c.table === "kit_items" ? { error: { message: "x" } } : {});
    expect((await call(alertHandler, "PATCH", { patchedOn: null, version: "9" }, { id: ALERT_ID }))._getStatusCode()).toBe(500);
    state.respond = (c) => (c.table === "emerging_threat_alerts" && c.op === "select" ? { data: { id: ALERT_ID, kit_item_id: ITEM_ID, matched_at: "2026-11-20T00:00:00Z" } } : c.table === "kit_items" ? { data: itemRow({ version: "9" }) } : {});
    viewMock.mockRejectedValueOnce(new Error("x"));
    checkMock.mockResolvedValueOnce({ item: itemRow(), error: "deferred" });
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    const res = await call(alertHandler, "PATCH", { patchedOn: null, version: "9" }, { id: ALERT_ID });
    expect(res._getStatusCode()).toBe(200);
    expect(json(res).item.version).toBe("9");
    warn.mockRestore();
  });
});
