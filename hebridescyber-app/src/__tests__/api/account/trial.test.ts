import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const m = vi.hoisted(() => ({ auth: vi.fn(), limit: vi.fn(), load: vi.fn(), start: vi.fn() }));
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: m.auth, supabaseAdmin: {} }));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: m.limit }));
vi.mock("@/lib/trial", async (original) => ({ ...(await original<object>()), loadTrial: m.load, startTrial: m.start }));

import handler from "@/pages/api/account/trial";

async function call(method: RequestMethod = "GET", body: Record<string, unknown> = {}) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body });
  await handler(req, res);
  return res;
}
const start = (domain: unknown = "shop.example") => call("POST", { domain });

describe("/api/account/trial", () => {
  beforeEach(() => {
    vi.stubEnv("TRIALS_ENABLED", "true");
    vi.spyOn(console, "error").mockImplementation(() => {});
    m.auth.mockReset().mockResolvedValue({ ownerId: "u1", via: "session" });
    m.limit.mockReset().mockResolvedValue({ allowed: true, retryAfterSeconds: 0 });
    m.load.mockReset().mockResolvedValue({ available: true, days: 14, sites: ["shop.example"] });
    m.start.mockReset().mockResolvedValue({ status: "started", endsOn: "2027-01-24", monitored: true });
  });
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it("says what is on offer, and starts it for the caller's own account", async () => {
    expect((await call())._getJSONData()).toEqual({ available: true, days: 14, sites: ["shop.example"] });
    const res = await start(" Shop.Example ");
    expect(res._getStatusCode()).toBe(200);
    expect(res._getJSONData()).toEqual({ endsOn: "2027-01-24", monitored: true });
    expect(m.start).toHaveBeenCalledWith(expect.anything(), "u1", "shop.example");
  });

  it("offers and starts nothing while switched off", async () => {
    vi.stubEnv("TRIALS_ENABLED", "");
    expect((await call())._getJSONData()).toEqual({ available: false });
    expect((await start())._getStatusCode()).toBe(404);
    expect(m.load).not.toHaveBeenCalled();
    expect(m.start).not.toHaveBeenCalled();
  });

  it.each([["had_plan", 409], ["site_used", 409], ["not_proved", 403]])("answers %s with %i and words to act on", async (status, code) => {
    m.start.mockResolvedValue({ status });
    const res = await start();
    expect(res._getStatusCode()).toBe(code);
    expect((res._getJSONData() as { error: string }).error).toMatch(/\w+ \w+/);
  });

  it.each([
    ["signed out", 401, () => m.auth.mockResolvedValue(null)],
    ["an API key", 403, () => m.auth.mockResolvedValue({ ownerId: "u1", via: "api_key" })],
    ["too many", 429, () => m.limit.mockResolvedValue({ allowed: false, retryAfterSeconds: 60 })],
  ])("refuses %s with %i", async (_n, code, arrange) => {
    arrange();
    expect((await start())._getStatusCode()).toBe(code);
    expect(m.start).not.toHaveBeenCalled();
  });

  it("refuses a missing site and other methods, and hides what went wrong", async () => {
    expect((await start(""))._getStatusCode()).toBe(400);
    expect((await call("DELETE"))._getStatusCode()).toBe(405);
    m.start.mockRejectedValue(new Error("secret table"));
    m.load.mockRejectedValue(new Error("secret table"));
    for (const res of [await start(), await call()]) {
      expect(res._getStatusCode()).toBe(500);
      expect(res._getData()).not.toContain("secret table");
    }
  });
});
