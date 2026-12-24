import { describe, expect, it } from "vitest";
import { ENTITLEMENTS, cadenceLabel, priceLabel, sitesLabel } from "./entitlements";
import { SUBSCRIPTION_PLANS } from "./planAccess";
import { PLAN_PRICE_GBP } from "./revenueMetrics";
import { SCAN_INTERVAL_DAYS } from "./scanCadence";

describe("ENTITLEMENTS", () => {
  // Written out on purpose: changing what a customer gets should mean changing this too.
  it("holds what each plan includes", () => {
    expect(ENTITLEMENTS).toEqual({
      basic: { monitoredSites: 1, scanIntervalDays: 7, priceGbpPerMonth: 20 },
      pro: { monitoredSites: 3, scanIntervalDays: 1, priceGbpPerMonth: 35 },
      agency: { monitoredSites: 15, scanIntervalDays: 1, priceGbpPerMonth: 75 },
      tier_a: { monitoredSites: 15, scanIntervalDays: 1, priceGbpPerMonth: null },
      lookout_essentials: { monitoredSites: 3, scanIntervalDays: 1, priceGbpPerMonth: null },
      lookout_assured: { monitoredSites: 10, scanIntervalDays: 1, priceGbpPerMonth: null },
    });
  });

  it("is what the scan schedule and the revenue figures use", () => {
    for (const plan of SUBSCRIPTION_PLANS) {
      expect(SCAN_INTERVAL_DAYS[plan]).toBe(ENTITLEMENTS[plan].scanIntervalDays);
      expect(PLAN_PRICE_GBP[plan]).toBe(ENTITLEMENTS[plan].priceGbpPerMonth);
    }
  });

  it("words the pricing page", () => {
    expect([sitesLabel("basic"), sitesLabel("pro"), sitesLabel("agency")]).toEqual(["1 monitored site", "Up to 3 monitored sites", "Up to 15 monitored sites"]);
    expect([cadenceLabel("basic"), cadenceLabel("pro")]).toEqual(["Weekly automated scans", "Daily automated scans"]);
    expect([priceLabel("basic"), priceLabel("tier_a")]).toEqual(["£20/mo", "Contact us"]);
  });
});
