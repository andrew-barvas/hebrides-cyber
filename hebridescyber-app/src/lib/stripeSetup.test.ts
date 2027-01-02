import { readFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it, vi } from "vitest";
import type Stripe from "stripe";
import { STRIPE_EVENTS, stripeSetup } from "./stripeSetup";

const URL_ = "https://www.hebridescyber.co.uk/api/stripe/webhook";
const ENV = {
  STRIPE_SECRET_KEY: "sk_live_x",
  STRIPE_WEBHOOK_SECRET: "whsec_x",
  STRIPE_PRICE_BASIC: "price_basic",
  STRIPE_PRICE_PRO: "price_pro",
  STRIPE_PRICE_AGENCY: "price_agency",
};
const EVENTS = Object.keys(STRIPE_EVENTS);
const month = { interval: "month", interval_count: 1 };
const PRICES: Record<string, object> = {
  price_basic: { active: true, currency: "gbp", unit_amount: 2000, recurring: month },
  price_pro: { active: true, currency: "gbp", unit_amount: 3500, recurring: month },
  price_agency: { active: true, currency: "gbp", unit_amount: 7500, recurring: month },
};
const PORTAL = { features: { subscription_update: { enabled: true }, subscription_cancel: { enabled: true }, payment_method_update: { enabled: true } } };

type Parts = { endpoints?: object[]; prices?: Record<string, object>; portals?: object[]; fail?: boolean };
function check({ endpoints = [{ url: URL_, status: "enabled", enabled_events: EVENTS }], prices = PRICES, portals = [PORTAL], fail = false }: Parts = {}, env: Record<string, string | undefined> = ENV) {
  const list = (data: object[]) => async () => {
    if (fail) throw new Error("This key can't read that");
    return { data };
  };
  const stripe = {
    webhookEndpoints: { list: list(endpoints) },
    billingPortal: { configurations: { list: list(portals) } },
    prices: {
      retrieve: async (id: string) => {
        if (fail || !prices[id]) throw new Error("No such price");
        return prices[id];
      },
    },
  } as unknown as Stripe;
  return stripeSetup(() => stripe, env).then((checks) => Object.fromEntries(checks.map((c) => [c.id, c])));
}

describe("stripeSetup", () => {
  it("lists exactly the events the webhook acts on", () => {
    const source = readFileSync(path.resolve(__dirname, "../pages/api/stripe/webhook.ts"), "utf8");
    expect([...source.matchAll(/^\s*case "([^"]+)": \{/gm)].map((m) => m[1]).sort()).toEqual([...EVENTS].sort());
  });

  it("is all done when Stripe matches the site", async () => {
    const all = await check();
    expect(Object.values(all).filter((c) => c.status !== "done" && !c.id.startsWith("plan_lookout"))).toEqual([]);
    expect(all.plan_basic.detail).toContain("£20");
  });

  it("names an event that isn't switched on, and what goes wrong without it", async () => {
    const { events } = await check({ endpoints: [{ url: URL_, status: "enabled", enabled_events: EVENTS.filter((e) => e !== "customer.subscription.updated") }] });
    expect(events.status).toBe("todo");
    expect(events.detail).toContain("customer.subscription.updated");
    expect(events.detail).toMatch(/paid/);
    expect(events.detail).not.toContain("checkout.session.completed");
  });

  it("accepts an endpoint that sends every event", async () => {
    expect((await check({ endpoints: [{ url: URL_, status: "enabled", enabled_events: ["*"] }] })).events.status).toBe("done");
  });

  it.each([
    ["none", []],
    ["the bare domain, which only redirects", [{ url: URL_.replace("www.", ""), status: "enabled", enabled_events: ["*"] }]],
    ["one that is switched off", [{ url: URL_, status: "disabled", enabled_events: ["*"] }]],
  ])("wants a working address: %s", async (_what, endpoints) => {
    const all = await check({ endpoints });
    expect(all.endpoint.status).toBe("todo");
    expect(all.endpoint.detail).toContain(URL_);
    expect(all.events.status).toBe("todo");
  });

  it("says when the webhook's secret is missing", async () => {
    expect((await check({}, { ...ENV, STRIPE_WEBHOOK_SECRET: undefined })).secret.status).toBe("todo");
  });

  it.each([
    ["a different amount from our pricing page", { unit_amount: 1500 }, /£15.*£20/],
    ["another currency", { currency: "usd" }, /USD/],
    ["switched off", { active: false }, /archived/i],
    ["paid yearly", { recurring: { interval: "year", interval_count: 1 } }, /monthly/],
  ])("catches a price that is %s", async (_what, over, says) => {
    const { plan_basic } = await check({ prices: { ...PRICES, price_basic: { ...PRICES.price_basic, ...over } } });
    expect(plan_basic.status).toBe("todo");
    expect(plan_basic.detail).toMatch(says);
  });

  it("checks what Lookout costs too, for each way of paying", async () => {
    const env = { ...ENV, STRIPE_PRICE_LOOKOUT_ASSURED_ANNUAL: "price_year" };
    const year = { active: true, currency: "gbp", unit_amount: 299000, recurring: { interval: "year", interval_count: 1 } };
    expect((await check({ prices: { ...PRICES, price_year: year } }, env)).plan_lookout_assured.detail).toContain("Right: £2,990 annual");
    expect((await check({ prices: { ...PRICES, price_year: { ...year, unit_amount: 29900 } } }, env)).plan_lookout_assured.detail).toMatch(/Stripe charges £299, and our pricing page says £2,990/);
  });

  it("says a plan with no price can't be bought, and doesn't list one we don't sell online", async () => {
    const all = await check({}, { ...ENV, STRIPE_PRICE_PRO: undefined });
    expect(all.plan_pro).toMatchObject({ status: "todo", detail: expect.stringContaining("STRIPE_PRICE_PRO") });
    expect(all.plan_tier_a).toBeUndefined();
  });

  it("names what customers can't do on Stripe's billing page", async () => {
    const { portal } = await check({ portals: [{ features: { ...PORTAL.features, subscription_update: { enabled: false } } }] });
    expect(portal.status).toBe("todo");
    expect(portal.detail).toMatch(/change plan/);
    expect(portal.detail).not.toMatch(/card/);
  });

  it("says test mode takes no real money", async () => {
    expect((await check({}, { ...ENV, STRIPE_SECRET_KEY: "sk_test_x" })).mode).toMatchObject({ status: "todo", detail: expect.stringMatching(/test/i) });
  });

  it("never calls something done or wrong when Stripe couldn't be asked", async () => {
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    const all = await check({ fail: true });
    for (const id of ["endpoint", "events", "plan_basic", "portal"]) expect(all[id].status, id).toBe("unknown");
    vi.restoreAllMocks();
  });

  it("asks nothing without a key", async () => {
    const getStripe = vi.fn();
    expect(await stripeSetup(getStripe, {})).toEqual([expect.objectContaining({ id: "mode", status: "todo", detail: expect.stringContaining("STRIPE_SECRET_KEY") })]);
    expect(getStripe).not.toHaveBeenCalled();
  });
});
