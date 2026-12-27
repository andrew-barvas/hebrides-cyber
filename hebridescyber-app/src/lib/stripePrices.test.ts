// @vitest-environment node
import { afterEach, describe, expect, it, vi } from "vitest";
import { SUBSCRIPTION_PLANS } from "./planAccess";
import { planForPriceId, soldOnline } from "./stripePrices";

describe("plans sold online", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it("is every plan but Tier A", () => {
    expect(SUBSCRIPTION_PLANS.filter((plan) => !soldOnline(plan))).toEqual(["tier_a"]);
  });

  it("still recognises a Tier A price already being paid", () => {
    vi.stubEnv("STRIPE_PRICE_TIER_A", "price_tier_a_123");
    expect(planForPriceId("price_tier_a_123")).toBe("tier_a");
  });
});
