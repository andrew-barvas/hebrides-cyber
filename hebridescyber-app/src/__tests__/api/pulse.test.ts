import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const m = vi.hoisted(() => ({ auth: vi.fn(), rate: vi.fn(), load: vi.fn(), trend: vi.fn(), account: vi.fn(), db: { marker: "db" } }));
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: m.auth, supabaseAdmin: m.db }));
vi.mock("@/lib/findingAccess", () => ({ resolveFindingAccount: m.account }));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: m.rate }));
vi.mock("@/lib/pulse", () => ({ loadPulse: m.load }));
vi.mock("@/lib/pulseHistory", () => ({ loadPulseTrend: m.trend }));

import handler from "@/pages/api/pulse";

async function call(method: RequestMethod = "GET", query: Record<string, string> = {}) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query });
  await handler(req, res);
  return res;
}

beforeEach(() => {
  m.auth.mockReset().mockResolvedValue({ ownerId: "me" });
  m.rate.mockReset().mockResolvedValue({ allowed: true, retryAfterSeconds: 0 });
  m.account.mockReset().mockResolvedValue({ ok: true, ownerId: "me", canAct: true });
  m.load.mockReset().mockResolvedValue({ attention: [] });
  m.trend.mockReset().mockResolvedValue(null);
  vi.spyOn(console, "error").mockImplementation(() => {});
});

describe("GET /api/pulse", () => {
  it("answers for the caller's own account", async () => {
    const res = await call("GET", { owner: "someone-else" });
    expect(res._getStatusCode()).toBe(200);
    expect(m.load).toHaveBeenCalledWith(m.db, "me", expect.any(Date), { shared: false });
    expect(res.getHeader("Cache-Control")).toBe("private, no-store");
  });

  it("answers for a team's account only when the caller is on that team", async () => {
    m.account.mockResolvedValue({ ok: true, ownerId: "boss", canAct: false });
    await call("GET", { account: "boss" });
    expect(m.account).toHaveBeenCalledWith(m.db, { ownerId: "me" }, "boss", "view");
    expect(m.load).toHaveBeenCalledWith(m.db, "boss", expect.any(Date), { shared: true });
    expect(m.trend).toHaveBeenCalledWith(m.db, "boss");
    m.load.mockClear();
    m.account.mockResolvedValue({ ok: false, status: 404, error: "No such account on your teams." });
    expect((await call("GET", { account: "stranger" }))._getStatusCode()).toBe(404);
    expect(m.load).not.toHaveBeenCalled();
  });

  it("adds the trend, and still answers when only that can't be read", async () => {
    m.trend.mockResolvedValue({ since: "2026-11-29", open: 18, critical: 3 });
    expect((await call())._getJSONData()).toEqual({ attention: [], trend: { since: "2026-11-29", open: 18, critical: 3 } });
    expect(m.trend).toHaveBeenCalledWith(m.db, "me");
    m.trend.mockRejectedValue(new Error("down"));
    const res = await call();
    expect(res._getStatusCode()).toBe(200);
    expect(res._getJSONData()).toEqual({ attention: [], trend: null });
  });

  it("needs a GET, a signed-in caller and room under the limit", async () => {
    expect((await call("POST"))._getStatusCode()).toBe(405);
    m.rate.mockResolvedValue({ allowed: false, retryAfterSeconds: 12 });
    const limited = await call();
    expect(limited._getStatusCode()).toBe(429);
    expect(limited.getHeader("Retry-After")).toBe("12");
    m.auth.mockResolvedValue(null);
    expect((await call())._getStatusCode()).toBe(401);
    expect(m.load).not.toHaveBeenCalled();
  });

  it("keeps database wording out of a failure", async () => {
    m.load.mockRejectedValue(new Error("relation secret_table missing"));
    const res = await call();
    expect(res._getStatusCode()).toBe(500);
    expect(res._getData()).not.toContain("secret_table");
  });
});
