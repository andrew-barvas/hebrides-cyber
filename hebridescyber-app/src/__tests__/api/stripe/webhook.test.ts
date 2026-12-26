import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import type Stripe from "stripe";

const { constructEventMock, subscriptionsRetrieveMock, startMonitoringMock } = vi.hoisted(() => ({
  startMonitoringMock: vi.fn(),
  constructEventMock: vi.fn(),
  subscriptionsRetrieveMock: vi.fn(),
}));

vi.mock("@/lib/stripeClient", () => ({
  getStripe: () => ({
    webhooks: { constructEvent: constructEventMock },
    subscriptions: { retrieve: subscriptionsRetrieveMock },
  }),
}));

// Same call-order-queue pattern as run-scan.test.ts: each table's calls are
// resolved from a queue consumed in call order, and every chain method both
// returns the builder (for further chaining) and resolves via .then (for
// calls awaited without a .single()/.maybeSingle() terminal, e.g. .upsert()
// and bare .update().eq()).
type QueueMap = Record<string, unknown[]>;
let queues: QueueMap = {};
const insertedAuditLogs: unknown[] = [];
// Capture the payloads passed to upsert/update on subscriptions so tests
// can assert that plan:"basic" is never written on a missing-metadata event.
const upsertedSubscriptions: unknown[] = [];
const updatedSubscriptions: unknown[] = [];
const updatedUsers: unknown[] = [];

function makeBuilder(table: string) {
  const next = () => Promise.resolve(queues[table]?.shift() ?? { data: null, error: null });
  const builder: Record<string, unknown> = {
    select: () => builder,
    eq: () => builder,
    is: () => builder,
    upsert: (payload: unknown) => {
      if (table === "subscriptions") upsertedSubscriptions.push(payload);
      return builder;
    },
    update: (payload: unknown) => {
      if (table === "subscriptions") updatedSubscriptions.push(payload);
      if (table === "users") updatedUsers.push(payload);
      return builder;
    },
    insert: (payload: unknown) => {
      if (table === "audit_logs") insertedAuditLogs.push(payload);
      return builder;
    },
    single: next,
    maybeSingle: next,
    then: (resolve: (v: unknown) => void) => next().then(resolve),
  };
  return builder;
}

vi.mock("@/lib/supabaseAdmin", () => ({
  supabaseAdmin: { from: (table: string) => makeBuilder(table) },
}));

// Its own rules are tested in src/lib/startMonitoring.test.ts.
vi.mock("@/lib/startMonitoring", () => ({ startMonitoring: startMonitoringMock }));

import handler from "@/pages/api/stripe/webhook";

function mockReqRes() {
  return createMocks<NextApiRequest, NextApiResponse>({
    method: "POST",
    headers: { "stripe-signature": "t=1,v1=fake" },
  });
}

/** What Stripe answers when asked, unless a test says otherwise: the event is up to date. */
let latest: Record<string, unknown> = {};

function stripeEvent(id: string, type: string, object: Record<string, unknown>): Stripe.Event {
  latest = object;
  return { id, type, data: { object } } as unknown as Stripe.Event;
}

// webhook.ts reads the raw body via `await buffer(req)` (bodyParser is
// disabled — Stripe signatures are computed over the exact raw bytes).
// node-mocks-http's req is a real Readable; buffer() attaches its listeners
// synchronously up to that first await, so invoking the handler THEN
// immediately calling req.send() — before awaiting the handler's promise —
// delivers the body to the already-listening stream. The body's actual
// content is irrelevant here since constructEvent() is mocked and ignores
// it; only the request needing to end its stream matters.
async function callHandler(req: NextApiRequest, res: NextApiResponse) {
  const pending = handler(req, res);
  (req as unknown as { send: (data: unknown) => void }).send("{}");
  await pending;
}

describe("POST /api/stripe/webhook", () => {
  beforeEach(() => {
    queues = {};
    insertedAuditLogs.length = 0;
    upsertedSubscriptions.length = 0;
    updatedSubscriptions.length = 0;
    updatedUsers.length = 0;
    delete process.env.STRIPE_PRICE_PRO;
    constructEventMock.mockReset();
    subscriptionsRetrieveMock.mockReset().mockImplementation(async () => ({ status: "past_due", ...latest }));
    startMonitoringMock.mockReset().mockResolvedValue({ status: "not_proved", added: [], limit: 3 });
    process.env.STRIPE_WEBHOOK_SECRET = "whsec_test";
    delete process.env.RESEND_API_KEY;
  });

  afterEach(() => {
    delete process.env.STRIPE_WEBHOOK_SECRET;
  });

  it("rejects non-POST methods with 405", async () => {
    const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method: "GET" });
    await callHandler(req, res);
    expect(res._getStatusCode()).toBe(405);
  });

  it("returns 400 when the webhook secret is not configured", async () => {
    delete process.env.STRIPE_WEBHOOK_SECRET;
    const { req, res } = mockReqRes();
    await callHandler(req, res);
    expect(res._getStatusCode()).toBe(400);
  });

  it("returns 400 when signature verification throws", async () => {
    constructEventMock.mockImplementation(() => {
      throw new Error("signature mismatch");
    });
    const { req, res } = mockReqRes();
    await callHandler(req, res);
    expect(res._getStatusCode()).toBe(400);
    expect(res._getData()).toContain("signature mismatch");
  });

  it("skips an already-processed event without touching subscriptions", async () => {
    constructEventMock.mockReturnValue(stripeEvent("evt_1", "customer.subscription.deleted", { id: "sub_1" }));
    queues.audit_logs = [{ data: { id: "existing-log-row" } }]; // isAlreadyProcessed's lookup finds a row
    const { req, res } = mockReqRes();

    await callHandler(req, res);

    expect(res._getStatusCode()).toBe(200);
    expect(res._getJSONData()).toEqual({ received: true, skipped: true });
    expect(insertedAuditLogs).toHaveLength(0);
  });

  describe("no-downgrade safety", () => {
    it("subscription.updated with no metadata.plan updates status but NOT plan or source", async () => {
      constructEventMock.mockReturnValue(
        stripeEvent("evt_nd1", "customer.subscription.updated", {
          id: "sub_1",
          status: "active",
          current_period_end: 1_700_000_000,
          metadata: {}, // plan absent
        })
      );
      queues.audit_logs = [{ data: null }]; // not already processed
      queues.subscriptions = [{ data: { owner: "owner-1" } }];
      queues.users = [{ data: { email: "owner@example.com" } }];

      const { req, res } = mockReqRes();
      await callHandler(req, res);

      expect(res._getStatusCode()).toBe(200);
      // plan and source must NOT appear — they would overwrite the existing plan with "basic"
      expect(updatedSubscriptions).toHaveLength(1);
      expect(updatedSubscriptions[0]).not.toHaveProperty("plan");
      expect(updatedSubscriptions[0]).not.toHaveProperty("source");
      // status and period still update
      expect(updatedSubscriptions[0]).toMatchObject({ status: "active" });
      // audit log records the gap
      expect(insertedAuditLogs[0]).toMatchObject({ metadata: { plan_missing: true } });
    });

    it("checkout.session.completed with no metadata.plan does NOT upsert a subscription", async () => {
      constructEventMock.mockReturnValue(
        stripeEvent("evt_nd2", "checkout.session.completed", {
          client_reference_id: "owner-1",
          metadata: {}, // plan absent — must NOT activate basic
          subscription: null,
          customer: "cus_123",
        })
      );
      queues.audit_logs = [{ data: null }]; // not already processed

      const { req, res } = mockReqRes();
      await callHandler(req, res);

      expect(res._getStatusCode()).toBe(200);
      // No subscription row should have been written
      expect(upsertedSubscriptions).toHaveLength(0);
      // Audit log should record plan_missing
      expect(insertedAuditLogs).toHaveLength(1);
      expect(insertedAuditLogs[0]).toMatchObject({ metadata: { plan_missing: true } });
    });
  });

  describe("checkout.session.completed", () => {
    it("does nothing (but still 200s) when client_reference_id is missing", async () => {
      constructEventMock.mockReturnValue(
        stripeEvent("evt_2", "checkout.session.completed", { client_reference_id: null, metadata: { plan: "pro" } })
      );
      queues.audit_logs = [{ data: null }]; // not already processed
      const { req, res } = mockReqRes();

      await callHandler(req, res);

      expect(res._getStatusCode()).toBe(200);
      expect(insertedAuditLogs).toHaveLength(0);
    });

    it("activates the subscription, mirrors the Stripe customer id, and sends the welcome email once", async () => {
      constructEventMock.mockReturnValue(
        stripeEvent("evt_3", "checkout.session.completed", {
          client_reference_id: "owner-1",
          metadata: { plan: "pro" },
          subscription: "sub_123",
          customer: "cus_123",
        })
      );
      subscriptionsRetrieveMock.mockResolvedValue({ current_period_end: 1_700_000_000 });
      queues.audit_logs = [{ data: null }]; // not already processed
      // Two separate .from("users") calls happen here: the stripe_customer_id
      // mirror update (result unused), then the select for the welcome-email
      // decision — each consumes its own queue slot in call order.
      queues.users = [{}, { data: { email: "owner@example.com", onboarding_email_sent: false } }];
      process.env.RESEND_API_KEY = "re_test";
      const fetchMock = vi.fn().mockResolvedValue({ ok: true, json: async () => ({}), text: async () => "" });
      vi.stubGlobal("fetch", fetchMock);

      const { req, res } = mockReqRes();
      await callHandler(req, res);

      expect(res._getStatusCode()).toBe(200);
      expect(subscriptionsRetrieveMock).toHaveBeenCalledWith("sub_123");
      expect(fetchMock).toHaveBeenCalledTimes(1);
      expect(String(fetchMock.mock.calls[0][1].body)).toContain("Pro Plan");
      // No site proved yet, so the email asks for that and promises no scan.
      expect(startMonitoringMock).toHaveBeenCalledWith(expect.anything(), "owner-1", { via: "checkout" });
      expect(String(fetchMock.mock.calls[0][1].body)).toContain("prove a site is yours");
      expect(String(fetchMock.mock.calls[0][1].body)).not.toContain("within the next 24 hours");
      expect(updatedUsers).toContainEqual({ onboarding_email_sent: true });
      expect(insertedAuditLogs).toHaveLength(1);
      expect(insertedAuditLogs[0]).toMatchObject({ action: "stripe.checkout.completed", actor: "owner-1" });

      vi.unstubAllGlobals();
    });

    it.each(["lookout_essentials", "lookout_assured"] as const)("activates a %s checkout and sends the Lookout welcome, not the scanner one", async (plan) => {
      constructEventMock.mockReturnValue(
        stripeEvent("evt_lk", "checkout.session.completed", {
          client_reference_id: "owner-1",
          metadata: { plan, period: "quarterly" },
          subscription: "sub_lk",
          customer: "cus_lk",
        })
      );
      subscriptionsRetrieveMock.mockResolvedValue({ current_period_end: 1_700_000_000 });
      queues.audit_logs = [{ data: null }];
      queues.users = [{}, { data: { email: "owner@example.com", onboarding_email_sent: false } }];
      process.env.RESEND_API_KEY = "re_test";
      const fetchMock = vi.fn().mockResolvedValue({ ok: true, json: async () => ({}), text: async () => "" });
      vi.stubGlobal("fetch", fetchMock);

      const { req, res } = mockReqRes();
      await callHandler(req, res);

      expect(res._getStatusCode()).toBe(200);
      expect(upsertedSubscriptions[0]).toMatchObject({ plan, status: "active", source: "stripe", plan_ends_on: null });
      const body = String(fetchMock.mock.calls[0][1].body);
      expect(body).toContain(plan === "lookout_essentials" ? "Lookout Essentials Plan" : "Lookout Assured Plan");
      expect(body).toContain("not a penetration test");
      expect(body).not.toContain("within the next 24 hours");
      expect(insertedAuditLogs[0]).toMatchObject({ metadata: { plan, period: "quarterly" } });

      vi.unstubAllGlobals();
    });

    it("tells a customer who proved a site before paying that its scans are set up", async () => {
      constructEventMock.mockReturnValue(stripeEvent("evt_m", "checkout.session.completed", { client_reference_id: "owner-1", metadata: { plan: "basic" } }));
      startMonitoringMock.mockResolvedValue({ status: "monitored", added: ["shop.test"], limit: 1 });
      queues.audit_logs = [{ data: null }];
      queues.users = [{ data: { email: "owner@example.com", onboarding_email_sent: false } }];
      process.env.RESEND_API_KEY = "re_test";
      const fetchMock = vi.fn().mockResolvedValue({ ok: true, json: async () => ({}), text: async () => "" });
      vi.stubGlobal("fetch", fetchMock);

      const { req, res } = mockReqRes();
      await callHandler(req, res);

      expect(res._getStatusCode()).toBe(200);
      const body = String(fetchMock.mock.calls[0][1].body);
      expect(body).toContain("scan shop.test automatically, starting within a day");
      expect(body).not.toContain("attack input");
      vi.unstubAllGlobals();
    });

    it("answers 500 when monitoring couldn't be started, so Stripe sends the event again", async () => {
      constructEventMock.mockReturnValue(stripeEvent("evt_f", "checkout.session.completed", { client_reference_id: "owner-1", metadata: { plan: "basic" } }));
      startMonitoringMock.mockRejectedValue(new Error("database unavailable"));
      queues.audit_logs = [{ data: null }];

      const { req, res } = mockReqRes();
      await callHandler(req, res);

      expect(res._getStatusCode()).toBe(500);
      expect(insertedAuditLogs).toEqual([]);
    });

    it("does not send a duplicate welcome email when onboarding_email_sent is already true", async () => {
      constructEventMock.mockReturnValue(
        stripeEvent("evt_4", "checkout.session.completed", { client_reference_id: "owner-1", metadata: { plan: "basic" } })
      );
      queues.audit_logs = [{ data: null }];
      queues.users = [{ data: { email: "owner@example.com", onboarding_email_sent: true } }];
      process.env.RESEND_API_KEY = "re_test";
      const fetchMock = vi.fn().mockResolvedValue({ ok: true, json: async () => ({}), text: async () => "" });
      vi.stubGlobal("fetch", fetchMock);

      const { req, res } = mockReqRes();
      await callHandler(req, res);

      expect(res._getStatusCode()).toBe(200);
      expect(fetchMock).not.toHaveBeenCalled();

      vi.unstubAllGlobals();
    });
  });

  describe("customer.subscription.updated", () => {
    it.each([
      ["active", "active"],
      ["past_due", "past_due"],
      ["canceled", "cancelled"],
      ["paused", "inactive"],
    ] as const)("maps Stripe status %s to our status %s", async (stripeStatus, ourStatus) => {
      constructEventMock.mockReturnValue(
        stripeEvent("evt_5", "customer.subscription.updated", {
          id: "sub_1",
          status: stripeStatus,
          current_period_end: 1_700_000_000,
          metadata: { plan: "agency" },
        })
      );
      queues.audit_logs = [{ data: null }];
      queues.subscriptions = [{ data: { owner: "owner-1" } }];
      queues.users = [{ data: { email: "owner@example.com" } }];

      const { req, res } = mockReqRes();
      await callHandler(req, res);

      expect(res._getStatusCode()).toBe(200);
      expect(insertedAuditLogs[0]).toMatchObject({
        action: "stripe.subscription.updated",
        metadata: { plan: "agency", status: ourStatus },
      });
    });
  });

  describe("how often the customer pays", () => {
    const price = (interval: string, interval_count: number) => ({ items: { data: [{ price: { id: "price_x", recurring: { interval, interval_count } } }] } });
    const run = async (type: string, object: Record<string, unknown>) => {
      constructEventMock.mockReturnValue(stripeEvent("evt_period", type, object));
      queues.audit_logs = [{ data: null }];
      const { req, res } = mockReqRes();
      await callHandler(req, res);
      expect(res._getStatusCode()).toBe(200);
    };
    const updated = (extra: Record<string, unknown>) => run("customer.subscription.updated", { id: "sub_1", status: "active", current_period_end: 1_700_000_000, metadata: { plan: "lookout_assured" }, ...extra });

    it.each([
      ["month", 1, "monthly"],
      ["month", 3, "quarterly"],
      ["year", 1, "annual"],
      ["month", 12, "annual"],
    ])("saves it at checkout from the price (%s x %d is %s)", async (interval, count, period) => {
      subscriptionsRetrieveMock.mockResolvedValue({ current_period_end: 1_700_000_000, ...price(interval, count) });
      await run("checkout.session.completed", { client_reference_id: "owner-1", metadata: { plan: "lookout_essentials" }, subscription: "sub_1", customer: "cus_1" });
      expect(upsertedSubscriptions[0]).toMatchObject({ plan: "lookout_essentials", billing_period: period });
    });

    it("falls back to what was chosen at checkout when Stripe's answer has no price", async () => {
      subscriptionsRetrieveMock.mockResolvedValue({ current_period_end: 1_700_000_000 });
      await run("checkout.session.completed", { client_reference_id: "owner-1", metadata: { plan: "lookout_essentials", period: "quarterly" }, subscription: "sub_1", customer: "cus_1" });
      expect(upsertedSubscriptions[0]).toMatchObject({ billing_period: "quarterly" });
    });

    it("follows a change made in the billing portal", async () => {
      await updated(price("year", 1));
      expect(updatedSubscriptions[0]).toMatchObject({ billing_period: "annual" });
    });

    it("clears it for a period we don't sell, and leaves it alone when the event has no price", async () => {
      await updated(price("month", 6));
      expect(updatedSubscriptions[0]).toMatchObject({ billing_period: null });
      updatedSubscriptions.length = 0;
      await updated({});
      expect(updatedSubscriptions[0]).not.toHaveProperty("billing_period");
    });
  });

  describe("customer.subscription.updated and the grace period", () => {
    const updated = async (status: string) => {
      constructEventMock.mockReturnValue(stripeEvent("evt_g", "customer.subscription.updated", { id: "sub_1", status, current_period_end: 1_700_000_000, metadata: { plan: "pro" } }));
      queues.audit_logs = [{ data: null }];
      const { req, res } = mockReqRes();
      await callHandler(req, res);
      expect(res._getStatusCode()).toBe(200);
    };

    it("doesn't switch the plan off when Stripe says it is past due", async () => {
      await updated("past_due");
      expect(updatedSubscriptions[0]).not.toHaveProperty("status");
      expect(updatedSubscriptions[0]).not.toHaveProperty("grace_until");
      expect(updatedSubscriptions[1]).toMatchObject({ grace_until: expect.any(String) });
      expect(updatedSubscriptions[1]).not.toHaveProperty("status");
    });

    it("clears the date once a payment succeeds", async () => {
      await updated("active");
      expect(updatedSubscriptions).toHaveLength(1);
      expect(updatedSubscriptions[0]).toMatchObject({ status: "active", grace_until: null });
    });
  });

  describe("invoice.payment_failed", () => {
    it("does nothing when the invoice has no subscription id", async () => {
      constructEventMock.mockReturnValue(stripeEvent("evt_6", "invoice.payment_failed", { subscription: null }));
      queues.audit_logs = [{ data: null }];

      const { req, res } = mockReqRes();
      await callHandler(req, res);

      expect(res._getStatusCode()).toBe(200);
      expect(insertedAuditLogs).toHaveLength(0);
    });

    it("records the failure", async () => {
      constructEventMock.mockReturnValue(stripeEvent("evt_7", "invoice.payment_failed", { subscription: "sub_1" }));
      queues.audit_logs = [{ data: null }];
      queues.subscriptions = [{ data: { owner: "owner-1" } }];
      queues.users = [{ data: { email: "owner@example.com" } }];

      const { req, res } = mockReqRes();
      await callHandler(req, res);

      expect(res._getStatusCode()).toBe(200);
      expect(insertedAuditLogs[0]).toMatchObject({ action: "stripe.payment_failed" });
    });
  });

  describe("the email about a failed payment", () => {
    const emailFetch = vi.fn();
    const sent = () => emailFetch.mock.calls.map((c) => JSON.parse(String(c[1].body)) as { to: string | string[]; subject: string; html: string });
    beforeEach(() => {
      process.env.RESEND_API_KEY = "re_test";
      emailFetch.mockReset().mockResolvedValue({ ok: true, json: async () => ({}), text: async () => "" });
      vi.stubGlobal("fetch", emailFetch);
    });
    afterEach(() => {
      delete process.env.RESEND_API_KEY;
      vi.unstubAllGlobals();
    });

    const fail = async (started: unknown[] = [{ owner: "owner-1", plan: "pro" }]) => {
      constructEventMock.mockReturnValue(stripeEvent("evt_pay", "invoice.payment_failed", { subscription: "sub_1" }));
      queues.audit_logs = [{ data: null }];
      queues.subscriptions = [{ data: { owner: "owner-1" } }, { data: started, error: null }, { data: { owner: "owner-1" } }];
      queues.users = [{ data: { email: "owner@example.com" } }, { data: { email: "owner@example.com" } }];
      const { req, res } = mockReqRes();
      await callHandler(req, res);
      return res._getStatusCode();
    };

    it.each(["subscriptions", "users"])("starts no grace period until it knows who to tell, so a retry still can (%s)", async (table) => {
      vi.spyOn(console, "error").mockImplementation(() => undefined);
      constructEventMock.mockReturnValue(stripeEvent("evt_pay", "invoice.payment_failed", { subscription: "sub_1" }));
      queues = { subscriptions: [{ data: { owner: "owner-1" } }], users: [], audit_logs: [{ data: null }] };
      queues[table] = [{ data: null, error: { message: "down" } }];
      const { req, res } = mockReqRes();
      await callHandler(req, res);
      expect(res._getStatusCode()).toBe(500);
      expect(updatedSubscriptions).toEqual([]);
    });

    it("tells the customer, and keeps their plan on", async () => {
      expect(await fail()).toBe(200);
      expect(updatedSubscriptions).toEqual([{ grace_until: expect.any(String), updated_at: expect.any(String) }]);
      expect(sent()).toHaveLength(1);
      const [mail] = sent();
      expect(JSON.stringify(mail.to)).toContain("owner@example.com");
      expect(mail.subject).toBe("Your Hebrides Cyber payment didn't go through");
      expect(mail.html).toContain("Pro plan");
      expect(mail.html).toContain("/account");
      expect(mail.html).toContain("Your scans and paid features carry on until");
    });

    it("stays quiet when the grace period has already started", async () => {
      expect(await fail([])).toBe(200);
      expect(sent()).toEqual([]);
    });

    it("sends nothing for a subscription we don't know", async () => {
      constructEventMock.mockReturnValue(stripeEvent("evt_pay", "invoice.payment_failed", { subscription: "sub_x" }));
      queues.audit_logs = [{ data: null }];
      const { req, res } = mockReqRes();
      await callHandler(req, res);
      expect(res._getStatusCode()).toBe(200);
      expect(sent()).toEqual([]);
    });

    it("still answers Stripe when the email can't be sent", async () => {
      vi.spyOn(console, "error").mockImplementation(() => {});
      emailFetch.mockRejectedValue(new Error("down"));
      expect(await fail()).toBe(200);
      vi.restoreAllMocks();
    });
  });

  describe("customer.subscription.deleted", () => {
    it("marks the subscription cancelled", async () => {
      constructEventMock.mockReturnValue(stripeEvent("evt_8", "customer.subscription.deleted", { id: "sub_1", cancellation_details: { feedback: "too_expensive", reason: "cancellation_requested", comment: "Sam in accounts said no" } }));
      queues.audit_logs = [{ data: null }];
      queues.subscriptions = [{ data: { owner: "owner-1" } }];
      queues.users = [{ data: { email: "owner@example.com" } }];

      const { req, res } = mockReqRes();
      await callHandler(req, res);

      expect(res._getStatusCode()).toBe(200);
      expect(insertedAuditLogs[0]).toMatchObject({ action: "stripe.subscription.deleted", metadata: { cancel_reason: "too_expensive" } });
      expect(JSON.stringify(insertedAuditLogs)).not.toContain("Sam"); // their words stay in Stripe
      // A date left behind would start the days of grace again if they come back.
      expect(updatedSubscriptions).toEqual([expect.objectContaining({ status: "cancelled", grace_until: null })]);
    });
  });

  // Stripe doesn't promise an order, and sends an event again hours later when we answered 500.
  describe("an event that is out of date by the time it arrives", () => {
    const deliver = async (type: string, object: Record<string, unknown>, now: Record<string, unknown>) => {
      constructEventMock.mockReturnValue(stripeEvent("evt_late", type, object));
      subscriptionsRetrieveMock.mockResolvedValue({ id: "sub_1", current_period_end: 1_700_000_000, metadata: { plan: "pro" }, ...now });
      queues.audit_logs = [{ data: null }];
      const { req, res } = mockReqRes();
      await callHandler(req, res);
      expect(res._getStatusCode()).toBe(200);
      expect(insertedAuditLogs).toHaveLength(1);
    };

    it("starts no grace period for a payment that has since gone through", async () => {
      await deliver("invoice.payment_failed", { subscription: "sub_1" }, { status: "active" });
      expect(updatedSubscriptions).toEqual([]);
    });

    it("doesn't put a paid plan back to past due", async () => {
      await deliver("customer.subscription.updated", { id: "sub_1", status: "past_due", current_period_end: 1_600_000_000, metadata: { plan: "pro" } }, { status: "active" });
      expect(updatedSubscriptions).toEqual([expect.objectContaining({ status: "active", grace_until: null, current_period_end: new Date(1_700_000_000_000).toISOString() })]);
    });

    it("doesn't bring back a plan cancelled since", async () => {
      await deliver("customer.subscription.updated", { id: "sub_1", status: "active", current_period_end: 1_700_000_000, metadata: { plan: "pro" } }, { status: "canceled" });
      expect(updatedSubscriptions).toEqual([expect.objectContaining({ status: "cancelled" })]);
    });

    it("doesn't switch on a plan that was bought and cancelled before the checkout event arrived", async () => {
      await deliver("checkout.session.completed", { client_reference_id: "owner-1", metadata: { plan: "pro" }, subscription: "sub_1", customer: "cus_1" }, { status: "canceled" });
      expect(upsertedSubscriptions).toEqual([]);
      expect(startMonitoringMock).not.toHaveBeenCalled();
    });
  });

  it("acknowledges an unhandled event type with 200 and no writes", async () => {
    constructEventMock.mockReturnValue(stripeEvent("evt_9", "customer.updated", {}));
    queues.audit_logs = [{ data: null }];

    const { req, res } = mockReqRes();
    await callHandler(req, res);

    expect(res._getStatusCode()).toBe(200);
    expect(insertedAuditLogs).toHaveLength(0);
  });

  // Stripe retries an event that isn't answered with a 2xx. Answering 200 after
  // a failed write leaves a customer who has paid with no plan, for good.
  describe("a database write that fails", () => {
    const failed = { data: null, error: { message: "connection reset" } };
    it.each([
      ["checkout.session.completed", { client_reference_id: "owner-1", metadata: { plan: "pro" }, customer: "cus_1" }],
      ["customer.subscription.updated", { id: "sub_1", status: "active", current_period_end: 1_700_000_000, metadata: { plan: "pro" } }],
      ["invoice.payment_failed", { subscription: "sub_1" }],
      ["customer.subscription.deleted", { id: "sub_1" }],
    ])("%s answers 500 and is not marked processed", async (type, object) => {
      constructEventMock.mockReturnValue(stripeEvent("evt_fail", type, object));
      queues.audit_logs = [{ data: null }];
      queues.subscriptions = [failed];
      const { req, res } = mockReqRes();

      await callHandler(req, res);

      expect(res._getStatusCode()).toBe(500);
      expect(insertedAuditLogs).toHaveLength(0);
    });
  });

  it("takes the plan from the price, so a change made in the billing portal counts", async () => {
    process.env.STRIPE_PRICE_PRO = "price_pro";
    constructEventMock.mockReturnValue(
      stripeEvent("evt_portal", "customer.subscription.updated", {
        id: "sub_1",
        status: "active",
        current_period_end: 1_700_000_000,
        metadata: { plan: "basic" },
        items: { data: [{ price: { id: "price_pro" } }] },
      })
    );
    queues.audit_logs = [{ data: null }];
    const { req, res } = mockReqRes();

    await callHandler(req, res);

    expect(updatedSubscriptions[0]).toMatchObject({ plan: "pro", source: "stripe" });
    // A renewal or plan change must not bring back a site the customer removed.
    expect(startMonitoringMock).not.toHaveBeenCalled();
  });

  it("doesn't record a welcome email as sent when it wasn't", async () => {
    constructEventMock.mockReturnValue(stripeEvent("evt_w", "checkout.session.completed", { client_reference_id: "owner-1", metadata: { plan: "basic" } }));
    queues.audit_logs = [{ data: null }];
    queues.users = [{ data: { email: "owner@example.com", onboarding_email_sent: false } }];
    const { req, res } = mockReqRes(); // no RESEND_API_KEY

    await callHandler(req, res);

    expect(res._getStatusCode()).toBe(200);
    expect(updatedUsers).toEqual([]);
  });

  it("returns 500 without throwing when processing fails mid-event", async () => {
    constructEventMock.mockReturnValue(
      stripeEvent("evt_10", "checkout.session.completed", { client_reference_id: "owner-1", metadata: { plan: "pro" }, subscription: "sub_1" })
    );
    queues.audit_logs = [{ data: null }];
    subscriptionsRetrieveMock.mockRejectedValue(new Error("Stripe API unreachable"));

    const { req, res } = mockReqRes();
    await callHandler(req, res);

    expect(res._getStatusCode()).toBe(500);
  });
});
