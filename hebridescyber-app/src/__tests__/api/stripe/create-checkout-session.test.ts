import { describe, it, expect, vi, beforeEach } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import type { NextApiHandler } from "next";

const { sessionsListMock, sessionsExpireMock, checkoutSessionsCreateMock, getUserMock, subscriptionRowMock, subscriptionsRetrieveMock } = vi.hoisted(() => ({
  subscriptionRowMock: vi.fn(),
  subscriptionsRetrieveMock: vi.fn(),
  checkoutSessionsCreateMock: vi.fn(),
  sessionsListMock: vi.fn(),
  sessionsExpireMock: vi.fn(),
  getUserMock: vi.fn(),
}));

vi.mock("@/lib/stripeClient", () => ({
  getStripe: () => ({ checkout: { sessions: { create: checkoutSessionsCreateMock, list: sessionsListMock, expire: sessionsExpireMock } }, subscriptions: { retrieve: subscriptionsRetrieveMock } }),
}));

vi.mock("@/lib/supabaseAdmin", () => ({
  supabaseAdmin: {
    auth: { getUser: getUserMock },
    from: () => ({ select: () => ({ eq: (_column: string, owner: string) => ({ maybeSingle: () => subscriptionRowMock(owner) }) }) }),
  },
}));

function mockReqRes(body: Record<string, unknown>) {
  return createMocks<NextApiRequest, NextApiResponse>({
    method: "POST",
    headers: { authorization: "Bearer test-token" },
    body,
  });
}

// create-checkout-session.ts reads STRIPE_PRICE_* into a top-level
// PRICE_IDS constant at module load, not per-request. A plain top-level
// `import` hoists above any code in this file regardless of source order
// (an ESM transpilation rule, not something `vi.mock`-style tricks get
// around), so the env var has to be set and the module re-imported inside
// each test via vi.resetModules() + a dynamic import — the only way to
// control what PRICE_IDS actually captures per test.
async function loadHandler(): Promise<NextApiHandler> {
  vi.resetModules();
  const mod = await import("@/pages/api/stripe/create-checkout-session");
  return mod.default;
}

describe("POST /api/stripe/create-checkout-session", () => {
  beforeEach(() => {
    checkoutSessionsCreateMock.mockReset().mockResolvedValue({ url: "https://checkout.stripe.com/session-1" });
    getUserMock.mockReset().mockResolvedValue({
      data: { user: { id: "user-1", email: "owner@example.com" } },
      error: null,
    });
    subscriptionRowMock.mockReset().mockResolvedValue({ data: null, error: null });
    subscriptionsRetrieveMock.mockReset();
    sessionsListMock.mockReset().mockReturnValue([]);
    sessionsExpireMock.mockReset().mockResolvedValue({});
    delete process.env.STRIPE_PRICE_BASIC;
    delete process.env.STRIPE_PRICE_PRO;
    delete process.env.STRIPE_PRICE_AGENCY;
    for (const key of Object.keys(process.env)) {
      if (key.startsWith("STRIPE_PRICE_LOOKOUT_")) delete process.env[key];
    }
  });

  it("won't sell Tier A online, even with its price set", async () => {
    vi.stubEnv("STRIPE_PRICE_TIER_A", "price_tier_a_123");
    const { req, res } = mockReqRes({ plan: "tier_a" });
    await (await loadHandler())(req, res);
    vi.unstubAllEnvs();
    expect(res._getStatusCode()).toBe(400);
    expect(res._getJSONData()).toEqual({ error: expect.stringContaining("Contact us"), code: "checkout_unavailable" });
    expect(checkoutSessionsCreateMock).not.toHaveBeenCalled();
    expect(sessionsExpireMock).not.toHaveBeenCalled();
  });

  describe("a checkout left open in another tab", () => {
    beforeEach(() => {
      process.env.STRIPE_PRICE_PRO = "price_pro_123";
      sessionsListMock.mockReturnValue([
        { id: "cs_mine", client_reference_id: "user-1" },
        { id: "cs_theirs", client_reference_id: "user-2" },
      ]);
    });

    it("is closed first, so the card can't be charged twice", async () => {
      const handler = await loadHandler();
      const { req, res } = mockReqRes({ plan: "pro" });
      await handler(req, res);
      expect(res._getStatusCode()).toBe(200);
      expect(sessionsListMock).toHaveBeenCalledWith(expect.objectContaining({ status: "open" }));
      expect(sessionsExpireMock.mock.calls).toEqual([["cs_mine"]]);
      expect(sessionsExpireMock.mock.invocationCallOrder[0]).toBeLessThan(checkoutSessionsCreateMock.mock.invocationCallOrder[0]);
    });

    it("stops a new one when it can't be closed, as it may just have been paid", async () => {
      vi.spyOn(console, "error").mockImplementation(() => {});
      sessionsExpireMock.mockRejectedValue(new Error("This Session is complete"));
      const handler = await loadHandler();
      const { req, res } = mockReqRes({ plan: "pro" });
      await handler(req, res);
      expect(res._getStatusCode()).toBe(502);
      expect(checkoutSessionsCreateMock).not.toHaveBeenCalled();
    });
  });

  // Regression test for a real production bug: the created Checkout Session
  // carried `metadata.plan`, but the Stripe Subscription object it spawns
  // did not — webhook.ts's customer.subscription.updated handler reads
  // sub.metadata.plan and falls back to "basic" when it's absent, silently
  // downgrading Pro/Agency customers on their very first renewal or any
  // billing-portal change. subscription_data.metadata is what actually
  // stamps metadata onto the Subscription itself, not just the Session.
  it("stamps plan metadata onto subscription_data so it survives onto the Subscription object", async () => {
    process.env.STRIPE_PRICE_PRO = "price_pro_123";
    const handler = await loadHandler();
    const { req, res } = mockReqRes({ plan: "pro" });

    await handler(req, res);

    expect(res._getStatusCode()).toBe(200);
    expect(checkoutSessionsCreateMock).toHaveBeenCalledWith(
      expect.objectContaining({
        metadata: { plan: "pro", period: "monthly" },
        subscription_data: { metadata: { plan: "pro", period: "monthly" } },
      })
    );
  });

  it("tells the customer sign-up isn't open when a plan's price isn't configured, and logs which variable is missing", async () => {
    const log = vi.spyOn(console, "error").mockImplementation(() => undefined);
    const handler = await loadHandler();
    const { req, res } = mockReqRes({ plan: "basic" });

    await handler(req, res);

    expect(res._getStatusCode()).toBe(503);
    const body = JSON.parse(res._getData());
    expect(body.code).toBe("checkout_unavailable");
    expect(body.error).not.toMatch(/STRIPE|environment/);
    expect(log).toHaveBeenCalledWith(expect.stringContaining("STRIPE_PRICE_BASIC"));
    expect(checkoutSessionsCreateMock).not.toHaveBeenCalled();
    log.mockRestore();
  });

  // subscriptions holds one row per account, so a second checkout would
  // overwrite the first subscription's ID and leave it billing unseen.
  describe("an account that already has a subscription", () => {
    const start = async () => {
      process.env.STRIPE_PRICE_PRO = "price_pro_123";
      const handler = await loadHandler();
      const { req, res } = mockReqRes({ plan: "pro" });
      await handler(req, res);
      return res;
    };

    it.each(["active", "trialing", "past_due", "unpaid", "paused"])("refuses a second one while the first is %s", async (status) => {
      subscriptionRowMock.mockResolvedValue({ data: { stripe_subscription_id: "sub_1" }, error: null });
      subscriptionsRetrieveMock.mockResolvedValue({ status });

      const res = await start();

      expect(subscriptionRowMock).toHaveBeenCalledWith("user-1");
      expect(res._getStatusCode()).toBe(409);
      expect((res._getJSONData() as { code: string }).code).toBe("already_subscribed");
      expect(checkoutSessionsCreateMock).not.toHaveBeenCalled();
    });

    it.each(["canceled", "incomplete_expired"])("allows a new one once the first is %s", async (status) => {
      subscriptionRowMock.mockResolvedValue({ data: { stripe_subscription_id: "sub_1" }, error: null });
      subscriptionsRetrieveMock.mockResolvedValue({ status });

      expect((await start())._getStatusCode()).toBe(200);
    });

    it("allows one when Stripe has no such subscription, or an admin set the plan by hand", async () => {
      subscriptionRowMock.mockResolvedValueOnce({ data: { stripe_subscription_id: "sub_gone" }, error: null });
      subscriptionsRetrieveMock.mockRejectedValueOnce(Object.assign(new Error("No such subscription"), { code: "resource_missing" }));
      expect((await start())._getStatusCode()).toBe(200);

      subscriptionRowMock.mockResolvedValueOnce({ data: { stripe_subscription_id: null }, error: null });
      expect((await start())._getStatusCode()).toBe(200);
      expect(subscriptionsRetrieveMock).toHaveBeenCalledTimes(1);
    });

    it("doesn't start a checkout when it can't tell", async () => {
      const log = vi.spyOn(console, "error").mockImplementation(() => undefined);
      subscriptionRowMock.mockResolvedValueOnce({ data: null, error: { message: "timeout" } });
      expect((await start())._getStatusCode()).toBe(502);

      subscriptionRowMock.mockResolvedValueOnce({ data: { stripe_subscription_id: "sub_1" }, error: null });
      subscriptionsRetrieveMock.mockRejectedValueOnce(new Error("network"));
      expect((await start())._getStatusCode()).toBe(502);

      expect(checkoutSessionsCreateMock).not.toHaveBeenCalled();
      log.mockRestore();
    });
  });

  it("returns 400 for a plan that doesn't exist", async () => {
    const handler = await loadHandler();
    for (const plan of [undefined, "enterprise", "__proto__"]) {
      const { req, res } = mockReqRes({ plan });
      await handler(req, res);
      expect(res._getStatusCode()).toBe(400);
    }
    expect(checkoutSessionsCreateMock).not.toHaveBeenCalled();
  });

  it("checks out each Lookout plan at the price for the chosen billing period", async () => {
    const prices: Record<string, string> = {
      STRIPE_PRICE_LOOKOUT_ESSENTIALS_MONTHLY: "price_ess_m",
      STRIPE_PRICE_LOOKOUT_ESSENTIALS_QUARTERLY: "price_ess_q",
      STRIPE_PRICE_LOOKOUT_ESSENTIALS_ANNUAL: "price_ess_a",
      STRIPE_PRICE_LOOKOUT_ASSURED_MONTHLY: "price_ass_m",
      STRIPE_PRICE_LOOKOUT_ASSURED_QUARTERLY: "price_ass_q",
      STRIPE_PRICE_LOOKOUT_ASSURED_ANNUAL: "price_ass_a",
    };
    Object.assign(process.env, prices);
    const handler = await loadHandler();

    const cases = [
      { plan: "lookout_essentials", period: "monthly", price: "price_ess_m" },
      { plan: "lookout_essentials", period: "quarterly", price: "price_ess_q" },
      { plan: "lookout_essentials", period: "annual", price: "price_ess_a" },
      { plan: "lookout_assured", period: "monthly", price: "price_ass_m" },
      { plan: "lookout_assured", period: "quarterly", price: "price_ass_q" },
      { plan: "lookout_assured", period: "annual", price: "price_ass_a" },
    ];
    for (const { plan, period, price } of cases) {
      checkoutSessionsCreateMock.mockClear();
      const { req, res } = mockReqRes({ plan, period });
      await handler(req, res);
      expect(res._getStatusCode()).toBe(200);
      expect(checkoutSessionsCreateMock).toHaveBeenCalledWith(
        expect.objectContaining({
          line_items: [{ price, quantity: 1 }],
          metadata: { plan, period },
          subscription_data: { metadata: { plan, period } },
        })
      );
    }
  });

  it("defaults a Lookout checkout with no period to monthly", async () => {
    process.env.STRIPE_PRICE_LOOKOUT_ASSURED_MONTHLY = "price_ass_m";
    const handler = await loadHandler();
    const { req, res } = mockReqRes({ plan: "lookout_assured" });

    await handler(req, res);

    expect(res._getStatusCode()).toBe(200);
    expect(checkoutSessionsCreateMock).toHaveBeenCalledWith(expect.objectContaining({ line_items: [{ price: "price_ass_m", quantity: 1 }] }));
  });

  // Until the owner creates the Lookout prices (OT-34), checkout must say so
  // rather than fall back to a scanner plan's price or another period's.
  it("answers 503 checkout_unavailable for a Lookout period whose price isn't set, even when other prices are", async () => {
    const log = vi.spyOn(console, "error").mockImplementation(() => undefined);
    process.env.STRIPE_PRICE_PRO = "price_pro_123";
    process.env.STRIPE_PRICE_AGENCY = "price_agency_123";
    process.env.STRIPE_PRICE_LOOKOUT_ESSENTIALS_MONTHLY = "price_ess_m";
    const handler = await loadHandler();

    for (const body of [
      { plan: "lookout_essentials", period: "annual" },
      { plan: "lookout_assured", period: "monthly" },
      { plan: "lookout_assured" },
    ]) {
      const { req, res } = mockReqRes(body);
      await handler(req, res);
      expect(res._getStatusCode()).toBe(503);
      expect(JSON.parse(res._getData()).code).toBe("checkout_unavailable");
    }
    expect(log).toHaveBeenCalledWith(expect.stringContaining("STRIPE_PRICE_LOOKOUT_ESSENTIALS_ANNUAL"));
    expect(log).toHaveBeenCalledWith(expect.stringContaining("STRIPE_PRICE_LOOKOUT_ASSURED_MONTHLY"));
    expect(checkoutSessionsCreateMock).not.toHaveBeenCalled();
    log.mockRestore();
  });

  it("returns 400 for a billing period the plan doesn't offer", async () => {
    process.env.STRIPE_PRICE_PRO = "price_pro_123";
    process.env.STRIPE_PRICE_LOOKOUT_ESSENTIALS_MONTHLY = "price_ess_m";
    const handler = await loadHandler();
    for (const body of [
      { plan: "pro", period: "annual" },
      { plan: "pro", period: "quarterly" },
      { plan: "lookout_essentials", period: "weekly" },
      { plan: "lookout_essentials", period: "__proto__" },
      { plan: "lookout_essentials", period: null },
    ]) {
      const { req, res } = mockReqRes(body);
      await handler(req, res);
      expect(res._getStatusCode()).toBe(400);
    }
    expect(checkoutSessionsCreateMock).not.toHaveBeenCalled();
  });

  it("keeps Stripe's own errors and missing keys out of the customer's view", async () => {
    const log = vi.spyOn(console, "error").mockImplementation(() => undefined);
    process.env.STRIPE_PRICE_PRO = "price_pro_123";
    const handler = await loadHandler();

    checkoutSessionsCreateMock.mockRejectedValueOnce(new Error("STRIPE_SECRET_KEY must be set"));
    const unconfigured = mockReqRes({ plan: "pro" });
    await handler(unconfigured.req, unconfigured.res);
    expect(unconfigured.res._getStatusCode()).toBe(503);
    expect(JSON.parse(unconfigured.res._getData()).code).toBe("checkout_unavailable");

    checkoutSessionsCreateMock.mockRejectedValueOnce(new Error("No such price: 'price_pro_123'"));
    const failed = mockReqRes({ plan: "pro" });
    await handler(failed.req, failed.res);
    expect(failed.res._getStatusCode()).toBe(502);
    expect(JSON.parse(failed.res._getData()).error).not.toMatch(/price_pro_123/);
    log.mockRestore();
  });
});
