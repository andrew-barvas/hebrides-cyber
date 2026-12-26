import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import handler from "@/pages/api/stripe/open-plans";
import { PRICE_ENV } from "@/lib/stripePrices";

const call = (method: RequestMethod = "GET") => {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method });
  handler(req, res);
  return res;
};

describe("GET /api/stripe/open-plans", () => {
  beforeEach(() => {
    for (const periods of Object.values(PRICE_ENV)) for (const name of Object.values(periods)) vi.stubEnv(name, "");
    vi.stubEnv("STRIPE_SECRET_KEY", "test-key");
  });
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it("lists only the plans and periods with a price, and never the price's ID", () => {
    vi.stubEnv("STRIPE_PRICE_LOOKOUT_ESSENTIALS_MONTHLY", "price_secretish");
    vi.stubEnv("STRIPE_PRICE_LOOKOUT_ESSENTIALS_ANNUAL", "price_other");
    const res = call();
    expect(res._getStatusCode()).toBe(200);
    expect(res._getJSONData().plans).toEqual({ basic: [], pro: [], agency: [], tier_a: [], lookout_essentials: ["monthly", "annual"], lookout_assured: [] });
    expect(res._getData()).not.toContain("price_");
  });

  it("opens nothing while Stripe itself isn't set up", () => {
    vi.stubEnv("STRIPE_PRICE_PRO", "price_1");
    vi.stubEnv("STRIPE_SECRET_KEY", "");
    expect(call()._getJSONData().plans.pro).toEqual([]);
  });

  it("only answers GET", () => {
    expect(call("POST")._getStatusCode()).toBe(405);
  });
});
