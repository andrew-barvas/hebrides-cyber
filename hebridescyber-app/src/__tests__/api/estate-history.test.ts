import { describe, it, expect, vi, beforeEach } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const { authMock, loadMock } = vi.hoisted(() => ({ authMock: vi.fn(), loadMock: vi.fn() }));
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: authMock, supabaseAdmin: { tag: "admin" } }));
vi.mock("@/lib/siteChanges", () => ({ loadSiteChanges: loadMock }));

import handler from "@/pages/api/estate/history";

async function call(method = "GET", days?: string) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method: method as "GET", query: days ? { days } : {} });
  await handler(req, res);
  return res;
}

describe("GET /api/estate/history", () => {
  beforeEach(() => {
    authMock.mockReset().mockResolvedValue({ ownerId: "o1", via: "session" });
    loadMock.mockReset().mockResolvedValue({ ok: true, changes: [], gaps: [], since: "2026-11-24T00:00:00Z", truncated: false });
  });

  it("returns the caller's own history for the window asked for", async () => {
    const res = await call("GET", "90");
    expect(res._getJSONData()).toEqual({ days: 90, since: "2026-11-24T00:00:00Z", truncated: false, changes: [], gaps: [] });
    expect(loadMock).toHaveBeenCalledWith({ tag: "admin" }, "o1", 90);
  });

  it("needs a caller and GET, and hides database errors", async () => {
    expect((await call("POST"))._getStatusCode()).toBe(405);
    authMock.mockResolvedValue(null);
    expect((await call())._getStatusCode()).toBe(401);
    authMock.mockResolvedValue({ ownerId: "o1", via: "session" });
    loadMock.mockResolvedValue({ ok: false, error: { message: 'relation "scans" does not exist' } });
    const res = await call();
    expect(res._getStatusCode()).toBe(500);
    expect(res._getData()).not.toContain("relation");
  });
});
