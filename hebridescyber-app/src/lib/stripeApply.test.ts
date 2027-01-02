import { afterEach, describe, expect, it, vi } from "vitest";
import type Stripe from "stripe";
import { LOOKOUT_PRICES_GBP } from "./entitlements";
import { applyStripeSetup, lookupKey } from "./stripeApply";
import { STRIPE_EVENTS, stripeSetup } from "./stripeSetup";

const ADDRESS = "https://www.hebridescyber.co.uk/api/stripe/webhook";
const ENV = { STRIPE_SECRET_KEY: "sk_live_x", STRIPE_WEBHOOK_SECRET: "whsec_x", STRIPE_PRICE_BASIC: "price_basic", STRIPE_PRICE_PRO: "price_pro", STRIPE_PRICE_AGENCY: "price_agency" };
const month = { interval: "month", interval_count: 1 };

/** A small Stripe: what it holds can be read back after it is changed. */
function account({ events = Object.keys(STRIPE_EVENTS), canChange = true, endpoint = true, portal = true } = {}) {
  const prices: Record<string, Record<string, unknown>> = {
    price_basic: { id: "price_basic", product: "prod_basic", active: true, currency: "gbp", unit_amount: 2000, recurring: month },
    price_pro: { id: "price_pro", product: "prod_pro", active: true, currency: "gbp", unit_amount: 3500, recurring: month },
    price_agency: { id: "price_agency", product: "prod_agency", active: true, currency: "gbp", unit_amount: 7500, recurring: month },
  };
  const products = new Map<string, unknown>();
  const hook = { id: "we_1", url: ADDRESS, status: "enabled", enabled_events: [...events] };
  const config = { id: "bpc_1", features: { subscription_update: { enabled: canChange }, subscription_cancel: { enabled: true }, payment_method_update: { enabled: true } } as Record<string, { enabled: boolean }> };
  const gone = () => Object.assign(new Error("No such product"), { code: "resource_missing" });
  const api = {
    prices: {
      retrieve: vi.fn(async (id: string) => prices[id]),
      list: vi.fn(async ({ lookup_keys }: { lookup_keys: string[] }) => ({ data: Object.values(prices).filter((p) => lookup_keys.includes(String(p.lookup_key))) })),
      create: vi.fn(async (p: Record<string, unknown>) => {
        const made: Record<string, unknown> = { ...p, id: `price_${String(p.lookup_key)}`, active: true };
        prices[String(made.id)] = made;
        return made;
      }),
    },
    products: {
      retrieve: vi.fn(async (id: string) => products.get(id) ?? Promise.reject(gone())),
      create: vi.fn(async (p: { id: string }) => (products.set(p.id, p), p)),
    },
    webhookEndpoints: {
      list: vi.fn(async () => ({ data: endpoint ? [hook] : [] })),
      update: vi.fn(async (_id: string, p: { enabled_events: string[] }) => Object.assign(hook, p)),
      create: vi.fn(),
    },
    billingPortal: {
      configurations: {
        list: vi.fn(async () => ({ data: portal ? [config] : [] })),
        update: vi.fn(async (_id: string, p: { features: Record<string, { enabled: boolean }> }) => Object.assign(config.features, p.features)),
      },
    },
  };
  return { api, prices, stripe: api as unknown as Stripe };
}

afterEach(() => vi.restoreAllMocks());

describe("applyStripeSetup", () => {
  it("makes the six Lookout prices at the amounts on our pricing page, and says which setting holds each", async () => {
    const a = account();
    const done = await applyStripeSetup(a.stripe, ENV);
    expect(done.problems).toEqual([]);
    expect(Object.keys(done.settings).sort()).toEqual(["ANNUAL", "MONTHLY", "QUARTERLY"].flatMap((p) => [`STRIPE_PRICE_LOOKOUT_ASSURED_${p}`, `STRIPE_PRICE_LOOKOUT_ESSENTIALS_${p}`]).sort());
    const quarterly = a.prices[done.settings.STRIPE_PRICE_LOOKOUT_ESSENTIALS_QUARTERLY];
    expect(quarterly).toMatchObject({ currency: "gbp", unit_amount: LOOKOUT_PRICES_GBP.lookout_essentials.quarterly * 100, recurring: { interval: "month", interval_count: 3 } });
    expect(a.prices[done.settings.STRIPE_PRICE_LOOKOUT_ASSURED_ANNUAL]).toMatchObject({ unit_amount: LOOKOUT_PRICES_GBP.lookout_assured.annual * 100, recurring: { interval: "year", interval_count: 1 } });
    expect(a.api.products.create).toHaveBeenCalledTimes(2);
  });

  it("what it makes passes our own check once the settings are saved", async () => {
    const a = account({ events: ["checkout.session.completed"], canChange: false });
    const { settings } = await applyStripeSetup(a.stripe, ENV);
    const checks = await stripeSetup(() => a.stripe, { ...ENV, ...settings });
    expect(checks.filter((c) => c.status !== "done")).toEqual([]);
  });

  it("makes nothing twice: a second press finds the first one's prices", async () => {
    const a = account();
    const first = await applyStripeSetup(a.stripe, ENV);
    const again = await applyStripeSetup(a.stripe, ENV);
    expect(again.settings).toEqual(first.settings);
    expect(again.made).toEqual([]);
    expect(a.api.prices.create).toHaveBeenCalledTimes(6);
  });

  it("never touches a price the site already uses, or sells Tier A online", async () => {
    const a = account();
    const { settings } = await applyStripeSetup(a.stripe, ENV);
    expect(Object.keys(settings).filter((k) => /BASIC|PRO$|AGENCY|TIER_A/.test(k))).toEqual([]);
  });

  it("won't offer an old price of ours that no longer matches the pricing page", async () => {
    const a = account();
    a.prices.old = { id: "old", lookup_key: lookupKey("lookout_assured", "annual"), active: true, currency: "gbp", unit_amount: 100, recurring: { interval: "year", interval_count: 1 } };
    const done = await applyStripeSetup(a.stripe, ENV);
    expect(done.settings.STRIPE_PRICE_LOOKOUT_ASSURED_ANNUAL).toBeUndefined();
    expect(done.problems.join()).toMatch(/Assured.*£1\b.*£2990|Assured.*£1\b.*£2,990/);
  });

  it("adds the events that are missing and keeps the ones already on", async () => {
    const a = account({ events: ["checkout.session.completed", "charge.refunded"] });
    const { made } = await applyStripeSetup(a.stripe, ENV);
    const sent = a.api.webhookEndpoints.update.mock.calls[0][1].enabled_events;
    expect(new Set(sent)).toEqual(new Set([...Object.keys(STRIPE_EVENTS), "charge.refunded"]));
    expect(made.join()).toContain("customer.subscription.updated");
  });

  it("leaves events alone when all are on, and never makes an endpoint, whose secret we couldn't store", async () => {
    const right = account();
    await applyStripeSetup(right.stripe, ENV);
    expect(right.api.webhookEndpoints.update).not.toHaveBeenCalled();
    const none = account({ endpoint: false });
    expect((await applyStripeSetup(none.stripe, ENV)).problems.join()).toContain(ADDRESS);
    expect(none.api.webhookEndpoints.create).not.toHaveBeenCalled();
  });

  it("lets customers change between the plans on sale, without changing what is already on", async () => {
    const a = account({ canChange: false });
    await applyStripeSetup(a.stripe, ENV);
    const features = (a.api.billingPortal.configurations.update.mock.calls[0][1] as { features: Record<string, unknown> }).features;
    expect(Object.keys(features)).toEqual(["subscription_update"]);
    expect(features.subscription_update).toMatchObject({
      enabled: true,
      default_allowed_updates: ["price"],
      products: [{ product: "prod_basic", prices: ["price_basic"] }, { product: "prod_pro", prices: ["price_pro"] }, { product: "prod_agency", prices: ["price_agency"] }],
    });
  });

  it("carries on when one part is refused, and says which", async () => {
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    const a = account({ canChange: false });
    a.api.prices.create.mockRejectedValue(new Error("This key can't make prices"));
    const done = await applyStripeSetup(a.stripe, ENV);
    expect(done.settings).toEqual({});
    expect(done.problems.length).toBeGreaterThan(0);
    expect(done.problems[0]).toContain("This key can't make prices");
    expect(a.api.billingPortal.configurations.update).toHaveBeenCalled();
  });
});
