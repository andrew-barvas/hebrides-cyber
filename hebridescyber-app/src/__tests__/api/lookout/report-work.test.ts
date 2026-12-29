import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const { mocks, asked } = vi.hoisted(() => ({ mocks: { caller: vi.fn(), row: vi.fn(), report: vi.fn(), work: vi.fn(), limit: vi.fn() }, asked: [] as unknown[] }));
vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: mocks.caller,
  supabaseAdmin: { from: () => { const q: Record<string, unknown> = { select: () => q, eq: (c: string, v: string) => { asked.push([c, v]); return q; }, maybeSingle: mocks.row }; return q; } },
}));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: mocks.limit }));
vi.mock("@/lib/lookoutReportVersions", () => ({ loadLookoutReport: mocks.report }));
vi.mock("@/lib/lookoutItemWork", () => ({ loadItemWork: mocks.work }));

import handler from "@/pages/api/lookout/reports/[id]/work";

async function call(method: RequestMethod = "GET") {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query: { id: "r1" } });
  await handler(req, res);
  return res;
}
const items = [{ id: "i1", host: "shop.example.com", check_id: "tls.expired" }];

beforeEach(() => {
  asked.length = 0;
  vi.spyOn(console, "error").mockImplementation(() => {});
  mocks.caller.mockReset().mockResolvedValue({ ownerId: "ann", via: "session" });
  mocks.limit.mockReset().mockResolvedValue({ allowed: true });
  mocks.row.mockReset().mockResolvedValue({ data: { id: "r1", status: "published" }, error: null });
  mocks.report.mockReset().mockResolvedValue({ ok: true, data: { content: { items } } });
  mocks.work.mockReset().mockResolvedValue({ items: [], people: [], couldNotCheck: [] });
});

describe("GET /api/lookout/reports/[id]/work", () => {
  it("reads the sent copy's items on the caller's own account", async () => {
    const res = await call();
    expect(res._getStatusCode()).toBe(200);
    expect(res._getJSONData()).toEqual({ items: [], people: [], couldNotCheck: [] });
    expect(asked).toEqual([["id", "r1"], ["customer", "ann"]]);
    expect(mocks.work).toHaveBeenCalledWith(expect.anything(), "ann", items);
  });

  it("is for a signed-in session, and only reads", async () => {
    expect((await call("POST"))._getStatusCode()).toBe(405);
    mocks.caller.mockResolvedValue({ ownerId: "ann", via: "api_key" });
    expect((await call())._getStatusCode()).toBe(403);
    mocks.caller.mockResolvedValue(null);
    expect((await call())._getStatusCode()).toBe(401);
    expect(mocks.work).not.toHaveBeenCalled();
  });

  it("answers 404 for a draft and for a report that isn't theirs", async () => {
    mocks.row.mockResolvedValue({ data: { id: "r1", status: "draft" }, error: null });
    expect((await call())._getStatusCode()).toBe(404);
    mocks.row.mockResolvedValue({ data: null, error: null });
    expect((await call())._getStatusCode()).toBe(404);
    mocks.row.mockResolvedValue({ data: { id: "r1", status: "published" }, error: null });
    mocks.report.mockResolvedValue({ ok: true, data: null });
    expect((await call())._getStatusCode()).toBe(404);
  });

  it("fails without the database's words, never with an empty list", async () => {
    const failures = [() => mocks.row.mockResolvedValue({ data: null, error: { message: "secret table" } }), () => mocks.report.mockResolvedValue({ ok: false, error: { message: "secret table" } }), () => mocks.work.mockRejectedValue(new Error("secret table"))];
    for (const fail of failures) {
      mocks.row.mockResolvedValue({ data: { id: "r1", status: "published" }, error: null });
      mocks.report.mockResolvedValue({ ok: true, data: { content: { items } } });
      fail();
      const res = await call();
      expect(res._getStatusCode()).toBe(500);
      expect(res._getData()).not.toContain("secret");
    }
  });
});
