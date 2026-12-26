// @vitest-environment node
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const h = vi.hoisted(() => ({ auth: vi.fn(), view: vi.fn(), load: vi.fn() }));
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: h.auth, supabaseAdmin: {} }));
vi.mock("@/lib/teamAccess", () => ({ callerCanView: h.view, callerCanActFor: async () => false }));
vi.mock("@/lib/findingHistory", () => ({ loadFindingHistory: h.load }));

import handler from "@/pages/api/findings/history";

const ME = "11111111-1111-4111-8111-111111111111";
const TEAM = "22222222-2222-4222-8222-222222222222";
async function get(query: Record<string, string>, method: RequestMethod = "GET") {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query });
  await handler(req, res);
  return { status: res._getStatusCode(), body: JSON.parse(res._getData() || "{}") };
}
const Q = { host: "Shop.Example", checkId: "a.b" };

beforeEach(() => {
  h.auth.mockReset().mockResolvedValue({ ownerId: ME, via: "session" });
  h.view.mockReset().mockResolvedValue(true);
  h.load.mockReset().mockResolvedValue({ ok: true, entries: [{ at: "2026-12-01T00:00:00Z", text: "First found by a scan", by: null }] });
});

describe("GET /api/findings/history", () => {
  it("answers for the caller's own finding", async () => {
    const r = await get(Q);
    expect(r).toMatchObject({ status: 200, body: { items: [{ text: "First found by a scan" }] } });
    expect(h.load).toHaveBeenCalledWith({}, ME, "shop.example", "a.b");
  });

  it("answers for a team's finding only to its members", async () => {
    expect((await get({ ...Q, account: TEAM })).status).toBe(200);
    expect(h.load.mock.calls[0][1]).toBe(TEAM);
    h.view.mockResolvedValue(false);
    expect((await get({ ...Q, account: TEAM })).status).toBe(404);
    expect(h.load).toHaveBeenCalledTimes(1);
  });

  it("refuses bad requests", async () => {
    expect((await get(Q, "POST")).status).toBe(405);
    expect((await get({ ...Q, host: "not a host" })).status).toBe(400);
    expect((await get({ host: Q.host })).status).toBe(400);
    h.auth.mockResolvedValue(null);
    expect((await get(Q)).status).toBe(401);
  });

  it("answers 500 without the detail when it can't be read", async () => {
    h.load.mockResolvedValue({ ok: false, error: { message: "relation x" } });
    const r = await get(Q);
    expect(r.status).toBe(500);
    expect(JSON.stringify(r.body)).not.toContain("relation x");
  });
});
