import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import type { FakeCall, FakeResult } from "@/lib/kitWatch/testFixtures";

const { adminMock, noticeMock, auditMock, state } = vi.hoisted(() => ({
  adminMock: vi.fn(),
  noticeMock: vi.fn(),
  auditMock: vi.fn(),
  state: { respond: (() => ({})) as (c: FakeCall) => FakeResult, calls: [] as FakeCall[] },
}));

vi.mock("@/lib/adminAuth", async () => {
  const { fakeSupabase } = await import("@/lib/kitWatch/testFixtures");
  return {
    requireAdmin: adminMock,
    supabaseAdmin: {
      from: (t: string) =>
        fakeSupabase((c) => {
          state.calls.push(c);
          return state.respond(c);
        }).client.from(t),
    },
  };
});
vi.mock("@/lib/lookoutReportVersions", () => ({ keepLookoutVersion: async () => ({ ok: true, data: { version: 1, sha256: "abc" } }) }));
vi.mock("@/lib/audit", () => ({ logAuditEvent: auditMock }));
vi.mock("@/lib/lookoutReportNotice", () => ({ sendReportNotices: noticeMock }));

import handler from "@/pages/api/admin/lookout/reports/[id]";

// node-mocks-http types the body as unknown here; the tests read fields off it.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const json = (r: { _getJSONData: () => unknown }) => r._getJSONData() as any;

const REPORT_ID = "33333333-3333-4333-8333-333333333333";
const ITEM_ID = "44444444-4444-4444-8444-444444444444";

const call = (method: RequestMethod, body?: Record<string, unknown>) => {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body, query: { id: REPORT_ID } });
  return handler(req, res).then(() => res);
};

/** The report row as stored, in a given status; items and saves answer from `extra`. */
function serve(status: string, extra: (c: FakeCall) => FakeResult | undefined = () => undefined) {
  state.respond = (c) => {
    const custom = extra(c);
    if (custom) return custom;
    if (c.table === "lookout_reports" && c.op === "select") return { data: { id: REPORT_ID, status, customer: "cust-1", summary: "s" } };
    if (c.table === "lookout_report_items" && c.op === "select") return { data: [{ id: ITEM_ID, priority: 1 }] };
    if (c.table === "lookout_reports" && c.op === "update") return { data: { id: REPORT_ID, status: (c.values as { status?: string }).status ?? status } };
    return {};
  };
}

beforeEach(() => {
  adminMock.mockReset().mockResolvedValue("admin-1");
  auditMock.mockReset();
  noticeMock.mockReset().mockResolvedValue({ owner: true, contacts: { sent: 1, failed: 0 } });
  state.calls = [];
  serve("draft");
});

describe("/api/admin/lookout/reports/[id]", () => {
  it("is admin-only", async () => {
    adminMock.mockResolvedValueOnce(null);
    expect((await call("GET"))._getStatusCode()).toBe(403);
    expect(state.calls).toEqual([]);
  });

  it("returns the report and its items in priority order", async () => {
    const res = await call("GET");
    expect(res._getStatusCode()).toBe(200);
    expect(json(res)).toEqual({ report: { id: REPORT_ID, status: "draft", customer: "cust-1", summary: "s" }, items: [{ id: ITEM_ID, priority: 1 }], sign_off: { required: false, blocked: null }, contacts: [] });
    const items = state.calls.find((c) => c.table === "lookout_report_items")!;
    expect(items.filters).toEqual([
      ["eq", "report_id", REPORT_ID],
      ["order", "priority", { ascending: true }],
    ]);
  });

  it("answers 404 for an unknown report, and 500 when a read fails", async () => {
    serve("draft", (c) => (c.table === "lookout_reports" ? { data: null } : undefined));
    expect((await call("GET"))._getStatusCode()).toBe(404);
    serve("draft", (c) => (c.table === "lookout_reports" ? { error: { message: "report read" } } : undefined));
    expect((await call("GET"))._getStatusCode()).toBe(500);
    serve("draft", (c) => (c.table === "lookout_report_items" ? { error: { message: "items read" } } : undefined));
    const res = await call("GET");
    expect(res._getStatusCode()).toBe(500);
    expect(json(res).error).toBe("items read");
    serve("draft", (c) => (c.table === "lookout_report_items" ? { data: null } : undefined));
    expect(json(await call("GET")).items).toEqual([]);
  });

  it("publishes a draft, saves edited items and the summary, and audits it", async () => {
    const res = await call("PATCH", {
      summary: "New summary",
      status: "published",
      items: [
        { id: ITEM_ID, included: false, priority: 2, fix_owner: "it_supplier" },
        { id: "55555555-5555-4555-8555-555555555555" },
      ],
    });
    expect(res._getStatusCode()).toBe(200);
    expect(json(res).report).toEqual({ id: REPORT_ID, status: "published" });
    const itemUpdates = state.calls.filter((c) => c.table === "lookout_report_items" && c.op === "update");
    expect(itemUpdates).toHaveLength(1); // the item with no changes is skipped
    expect(itemUpdates[0].values).toEqual({ included: false, priority: 2, fix_owner: "it_supplier" });
    expect(itemUpdates[0].filters).toEqual([
      ["eq", "id", ITEM_ID],
      ["eq", "report_id", REPORT_ID],
    ]);
    const save = { values: Object.assign({}, ...state.calls.filter((c) => c.table === "lookout_reports" && c.op === "update").map((c) => c.values)) };
    expect(save.values).toMatchObject({ summary: "New summary", status: "published", published_at: expect.any(String), updated_at: expect.any(String) });
    expect(auditMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ actorId: "admin-1", action: "lookout_report.published", resourceId: REPORT_ID, metadata: { customer: "cust-1", second_person: false, version: 1, sha256: "abc" } }));
  });

  it("takes a published report back to draft, clearing its publish date", async () => {
    serve("published");
    const res = await call("PATCH", { status: "draft" });
    expect(res._getStatusCode()).toBe(200);
    const save = { values: Object.assign({}, ...state.calls.filter((c) => c.table === "lookout_reports" && c.op === "update").map((c) => c.values)) };
    expect(save.values).toMatchObject({ status: "draft", published_at: null });
    expect(auditMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "lookout_report.unpublished" }));
  });

  it("edits the summary alone without a status change or an audit entry", async () => {
    const res = await call("PATCH", { summary: "Only words", status: "draft" });
    expect(res._getStatusCode()).toBe(200);
    const save = { values: Object.assign({}, ...state.calls.filter((c) => c.table === "lookout_reports" && c.op === "update").map((c) => c.values)) };
    expect(save.values).not.toHaveProperty("status");
    expect(auditMock).not.toHaveBeenCalled();
  });

  it("freezes an acknowledged report and refuses a move the admin can't make", async () => {
    serve("acknowledged");
    const frozen = await call("PATCH", { summary: "x" });
    expect(frozen._getStatusCode()).toBe(409);
    expect(json(frozen).error).toMatch(/acknowledged/);

    serve("draft");
    const res = await call("PATCH", { status: "draft", items: [] });
    expect(res._getStatusCode()).toBe(200);
    serve("published");
    expect((await call("PATCH", { status: "published" }))._getStatusCode()).toBe(200);
  });

  it("refuses an invalid body, and answers 500 when a save fails", async () => {
    expect((await call("PATCH", { status: "acknowledged" }))._getStatusCode()).toBe(400);
    expect((await call("PATCH", { items: [{ id: "not-a-uuid" }] }))._getStatusCode()).toBe(400);
    serve("draft", (c) => (c.table === "lookout_report_items" && c.op === "update" ? { error: { message: "item save" } } : undefined));
    expect((await call("PATCH", { items: [{ id: ITEM_ID, included: true }] }))._getStatusCode()).toBe(500);
    serve("draft", (c) => (c.table === "lookout_reports" && c.op === "update" ? { error: { message: "report save" } } : undefined));
    const res = await call("PATCH", { summary: "x" });
    expect(res._getStatusCode()).toBe(500);
    expect(json(res).error).toBe("report save");
  });

  it("shows the customer's contacts, the call list first, and says when they couldn't be read", async () => {
    serve("draft", (c) => (c.table === "lookout_contacts" ? { data: [{ id: "c1", name: "Ann", urgent_order: null }, { id: "c2", name: "Bob", urgent_order: 1 }] } : undefined));
    expect(json(await call("GET")).contacts.map((c: { name: string }) => c.name)).toEqual(["Bob", "Ann"]);
    expect(state.calls.find((c) => c.table === "lookout_contacts")!.filters).toEqual([["eq", "owner", "cust-1"]]);
    vi.spyOn(console, "error").mockImplementationOnce(() => undefined);
    serve("draft", (c) => (c.table === "lookout_contacts" ? { error: { message: "contacts read" } } : undefined));
    const res = await call("GET");
    expect([res._getStatusCode(), json(res).contacts]).toEqual([200, null]);
  });

  it("sends the notices once a report is published, and at no other time", async () => {
    const res = await call("PATCH", { status: "published" });
    expect(noticeMock).toHaveBeenCalledExactlyOnceWith(expect.anything(), { id: REPORT_ID, customer: "cust-1" });
    expect(json(res).notice).toEqual({ owner: true, contacts: { sent: 1, failed: 0 } });
    noticeMock.mockClear();

    await call("PATCH", { summary: "Still a draft" });
    serve("published");
    await call("PATCH", { status: "draft" });
    await call("PATCH", { summary: "A correction" });
    serve("draft", (c) => (c.table === "lookout_reports" && c.op === "update" ? { error: { message: "report save" } } : undefined));
    expect((await call("PATCH", { status: "published" }))._getStatusCode()).toBe(500);
    expect(noticeMock).not.toHaveBeenCalled();
  });

  it("rejects other methods", async () => {
    const res = await call("DELETE");
    expect(res._getStatusCode()).toBe(405);
    expect(res._getHeaders().allow).toBe("GET, PATCH");
  });
});
