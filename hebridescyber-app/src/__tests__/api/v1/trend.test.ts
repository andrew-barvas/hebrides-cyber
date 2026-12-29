import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const { authMock, eq, ilike, state } = vi.hoisted(() => ({ authMock: vi.fn(), eq: vi.fn(), ilike: vi.fn(), state: { result: { data: [] as unknown, error: null as unknown } } }));
vi.mock("@/lib/apiAuth", () => {
  const q = { select: () => q, eq: (c: string, v: unknown) => (eq(c, v), q), ilike: (c: string, v: unknown) => (ilike(c, v), q), order: () => q, limit: async () => state.result };
  return { requireApiScope: async (req: NextApiRequest, res: NextApiResponse, scope: string) => {
    const caller = await authMock(req, scope);
    if (!caller) res.status(401).json({ error: "Use: Authorization: Bearer <api-key>" });
    return caller;
  }, supabaseAdmin: { from: () => q } };
});
vi.mock("@sentry/nextjs", () => ({ captureException: vi.fn(), captureMessage: vi.fn() }));

import handler from "@/pages/api/v1/targets/[host]/trend";
import { trendSchema } from "@/lib/apiContract/schemas";
import { expectContract } from "@/lib/apiContract/testContract";

async function call(query: Record<string, string>, method: RequestMethod = "GET") {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query });
  await handler(req, res);
  return res;
}
const scan = (target_url: string, score: number | null, created_at: string) => ({ target_url, scan_results: [{ score, created_at }] });

beforeEach(() => {
  authMock.mockReset().mockResolvedValue({ ownerId: "o1", via: "key" });
  eq.mockReset();
  state.result = {
    data: [scan("https://shop.example.com/", 80, "2026-12-20T00:00:00Z"), scan("https://other.example.com", 10, "2026-12-19T00:00:00Z"), scan("not a url", 5, "2026-12-18T00:00:00Z"), scan("http://SHOP.example.com", 60, "2026-12-10T00:00:00Z"), scan("https://shop.example.com", null, "2026-12-01T00:00:00Z")],
    error: null,
  };
});

describe("GET /api/v1/targets/{host}/trend", () => {
  it("returns the caller's scores for that host, oldest first", async () => {
    const res = await call({ host: "Shop.example.com" });
    expect(res._getStatusCode()).toBe(200);
    expect(res._getJSONData()).toEqual({ host: "shop.example.com", points: [{ date: "2026-12-10T00:00:00Z", score: 60 }, { date: "2026-12-20T00:00:00Z", score: 80 }], count: 2 });
    expectContract(trendSchema, res._getJSONData());
    expect(authMock).toHaveBeenCalledWith(expect.anything(), "scans:read");
    expect(eq).toHaveBeenCalledWith("owner", "o1");
  });

  it("asks for that site's scans, so a busy account's other sites can't push them out", async () => {
    await call({ host: "Shop.example.com" });
    expect(ilike).toHaveBeenCalledWith("target_url", "%shop.example.com%");
  });

  it("keeps the newest scores when there are more than asked for", async () => {
    expect((await call({ host: "shop.example.com", limit: "1" }))._getJSONData()).toMatchObject({ points: [{ score: 80 }] });
  });

  it("refuses other methods, no key and no host, and hides a database error", async () => {
    expect((await call({ host: "x" }, "POST"))._getStatusCode()).toBe(405);
    expect((await call({ host: " " }))._getStatusCode()).toBe(400);
    vi.spyOn(console, "error").mockImplementation(() => {});
    state.result = { data: null, error: { message: "secret_table broke" } };
    const res = await call({ host: "x" });
    expect(res._getStatusCode()).toBe(500);
    expect(res._getData()).not.toContain("secret_table");
    authMock.mockResolvedValue(null);
    expect((await call({ host: "x" }))._getStatusCode()).toBe(401);
  });
});
