import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const { checkRateLimitMock } = vi.hoisted(() => ({ checkRateLimitMock: vi.fn() }));
vi.mock("@/lib/rateLimit", async (original) => ({ ...(await original<typeof import("@/lib/rateLimit")>()), checkRateLimit: checkRateLimitMock }));

import handler from "@/pages/api/stripe/open-plans";
import { PRICE_ENV } from "@/lib/stripePrices";

const call = async (method: RequestMethod = "GET") => {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method });
  await handler(req, res);
  return res;
};

/** The plans in an answer. */
const plansIn = (res: Awaited<ReturnType<typeof call>>) => (res._getJSONData() as { plans: Record<string, string[]> }).plans;

describe("GET /api/stripe/open-plans", () => {
  beforeEach(() => {
    checkRateLimitMock.mockReset().mockResolvedValue({ allowed: true, retryAfterSeconds: 0 });
    for (const periods of Object.values(PRICE_ENV)) for (const name of Object.values(periods)) vi.stubEnv(name, "");
    vi.stubEnv("STRIPE_SECRET_KEY", "test-key");
  });
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it("lists only the plans and periods with a price, and never the price's ID", async () => {
    vi.stubEnv("STRIPE_PRICE_LOOKOUT_ESSENTIALS_MONTHLY", "price_secretish");
    vi.stubEnv("STRIPE_PRICE_LOOKOUT_ESSENTIALS_ANNUAL", "price_other");
    const res = await call();
    expect(res._getStatusCode()).toBe(200);
    expect(plansIn(res)).toEqual({ basic: [], pro: [], agency: [], lookout_essentials: ["monthly", "annual"], lookout_assured: [] });
    expect(res._getData()).not.toContain("price_");
  });

  it("leaves out Tier A, which isn't sold online, even with its price set", async () => {
    vi.stubEnv("STRIPE_PRICE_TIER_A", "price_1");
    expect(plansIn(await call())).not.toHaveProperty("tier_a");
  });

  it("opens nothing while Stripe itself isn't set up", async () => {
    vi.stubEnv("STRIPE_PRICE_PRO", "price_1");
    vi.stubEnv("STRIPE_SECRET_KEY", "");
    expect(plansIn(await call()).pro).toEqual([]);
  });

  it("only answers GET", async () => {
    expect((await call("POST"))._getStatusCode()).toBe(405);
  });

  it("turns away a visitor who asks too often", async () => {
    checkRateLimitMock.mockResolvedValue({ allowed: false, retryAfterSeconds: 30 });
    const res = await call();
    expect(res._getStatusCode()).toBe(429);
    expect(res.getHeader("Retry-After")).toBe("30");
  });
});
