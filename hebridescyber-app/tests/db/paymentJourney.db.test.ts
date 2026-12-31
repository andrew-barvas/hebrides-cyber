// @vitest-environment node
// One customer from first payment to last, through the real checkout, webhook
// and billing routes, the real Stripe library and a real database (SC-05). The
// unit tests replace both, so they can't show that a signed Stripe event ends
// as a plan the database stores and the plan checks accept.
//
// Only Stripe's servers are replaced, by `stripeApi` below. It answers from
// what the routes sent it, so a plan or price lost on the way there is lost on
// the way back too. No card, key or network is used. Stripe's own settings, and
// one real purchase and refund, still need checking by hand.
//
// The steps follow on from each other, so they run in order.
import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { NextApiHandler } from "next";
import type { SupabaseClient } from "@supabase/supabase-js";
import { createMocks } from "node-mocks-http";
import Stripe from "stripe";
import { DB_TESTS_ENABLED, createTestDb, type TestDb } from "./harness";
import { POSTGREST_BIN, startPostgrest, type Postgrest } from "./postgrest";

const { state, emails } = vi.hoisted(() => ({
  state: { client: null as unknown, stripe: null as unknown },
  emails: [] as { to: string; subject: string }[],
}));
vi.mock("@/lib/supabaseAdmin", () => ({
  getSupabaseAdmin: () => state.client,
  supabaseAdmin: new Proxy({}, { get: (_t, p) => Reflect.get(state.client as object, p) }),
}));
vi.mock("@/lib/stripeClient", () => ({ getStripe: () => state.stripe }));
vi.mock("@/lib/email", async (original) => ({
  ...(await original<typeof import("@/lib/email")>()),
  sendEmail: async ({ to, subject }: { to: string; subject: string }) => {
    emails.push({ to, subject });
    return { ok: true };
  },
}));

import checkout from "../../src/pages/api/stripe/create-checkout-session";
import portal from "../../src/pages/api/stripe/customer-portal";
import webhook from "../../src/pages/api/stripe/webhook";
import { GRACE_DAYS, lapseExpiredGrace } from "../../src/lib/paymentGrace";
import { planGate } from "../../src/lib/planAccess";
import { readRunningSites } from "../../src/lib/siteLimits";

const PORT = 4031; // PostgREST; the /rest/v1 proxy is on PORT + 1
const ANN = "aaaaaaaa-0000-4000-8000-0000000000d1";
const BOB = "bbbbbbbb-0000-4000-8000-0000000000d1"; // pays for Pro throughout, and must never change
const WEBHOOK_SECRET = "whsec_test_only";
const DAY = 86_400_000;
const ends = Math.floor(Date.now() / 1000) + 30 * 86_400;

type Sub = { id: string; object: "subscription"; customer: string; status: string; current_period_end: number; cancel_at_period_end: boolean; metadata: Record<string, string>; items: { data: { price: { id: string; recurring: { interval: string; interval_count: number } } }[] } };
type Session = { id: string; object: "checkout.session"; status: string; url: string; client_reference_id: string | null; customer: string | null; subscription: string | null; metadata: Record<string, string> };

/** What Stripe would be holding. */
const subs = new Map<string, Sub>();
const sessions = new Map<string, { session: Session; form: URLSearchParams }>();
const portalCustomers: (string | null)[] = [];

const under = (form: URLSearchParams, prefix: string) =>
  Object.fromEntries([...form].filter(([k]) => k.startsWith(`${prefix}[`)).map(([k, v]) => [k.slice(prefix.length + 1, -1), v]));

const stripeApi: typeof fetch = async (input, init) => {
  const url = new URL(String(input));
  const route = `${init?.method ?? "GET"} ${url.pathname}`;
  const form = new URLSearchParams(String(init?.body ?? ""));
  const answer = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

  if (route.startsWith("GET /v1/subscriptions/")) {
    const sub = subs.get(url.pathname.split("/").at(-1) ?? "");
    return sub ? answer(sub) : answer({ error: { type: "invalid_request_error", code: "resource_missing", message: "No such subscription" } }, 404);
  }
  if (route === "GET /v1/checkout/sessions") {
    return answer({ object: "list", url: "/v1/checkout/sessions", has_more: false, data: [...sessions.values()].map((s) => s.session).filter((s) => s.status === url.searchParams.get("status")) });
  }
  if (route === "POST /v1/checkout/sessions") {
    const id = `cs_test_${randomUUID()}`;
    const session: Session = { id, object: "checkout.session", status: "open", url: `https://checkout.stripe.test/${id}`, client_reference_id: form.get("client_reference_id"), customer: null, subscription: null, metadata: under(form, "metadata") };
    sessions.set(id, { session, form });
    return answer(session);
  }
  if (/^POST \/v1\/checkout\/sessions\/[^/]+\/expire$/.test(route)) {
    const { session } = sessions.get(url.pathname.split("/")[4])!;
    session.status = "expired";
    return answer(session);
  }
  if (route === "POST /v1/billing_portal/sessions") {
    portalCustomers.push(form.get("customer"));
    return answer({ id: "bps_test", object: "billing_portal.session", url: "https://billing.stripe.test/session" });
  }
  throw new Error(`the Stripe stand-in has no answer for ${route}`);
};

describe.skipIf(!DB_TESTS_ENABLED || !POSTGREST_BIN)("a customer's payments, start to finish (real Postgres and PostgREST)", () => {
  let db: TestDb;
  let api: Postgrest;
  let client: SupabaseClient;
  let stripe: Stripe;

  async function call(handler: NextApiHandler, user: string, body: Record<string, unknown> = {}) {
    const { req, res } = createMocks({ method: "POST", body, headers: { authorization: `Bearer ${user}` } });
    await handler(req as never, res as never);
    return { status: res._getStatusCode(), body: res._getJSONData() };
  }

  const event = (type: string, object: unknown) => JSON.stringify({ id: `evt_${randomUUID()}`, object: "event", type, data: { object } });

  /** Sends an event as Stripe does: the exact bytes, with a signature over them. Answers the status. */
  async function deliver(payload: string, secret = WEBHOOK_SECRET): Promise<number> {
    const { req, res } = createMocks({ method: "POST", headers: { "stripe-signature": stripe.webhooks.generateTestHeaderString({ payload, secret }) } });
    const done = webhook(req as never, res as never);
    (req as unknown as { send: (data: unknown) => void }).send(payload); // the route reads the raw stream
    await done;
    return res._getStatusCode();
  }

  /** The customer pays on Stripe's page. Answers the event Stripe then sends. */
  function pay(): { sub: Sub; payload: string } {
    const open = [...sessions.values()].filter((s) => s.session.status === "open");
    expect(open).toHaveLength(1);
    const { session, form } = open[0];
    const sub: Sub = {
      id: `sub_${randomUUID()}`,
      object: "subscription",
      customer: `cus_${session.client_reference_id}`,
      status: "active",
      current_period_end: ends,
      cancel_at_period_end: false,
      metadata: under(form, "subscription_data[metadata]"),
      items: { data: [{ price: { id: form.get("line_items[0][price]") ?? "", recurring: { interval: "month", interval_count: 1 } } }] },
    };
    subs.set(sub.id, sub);
    Object.assign(session, { status: "complete", customer: sub.customer, subscription: sub.id });
    return { sub, payload: event("checkout.session.completed", session) };
  }

  /** Changes a subscription at Stripe and delivers the news. */
  async function change(sub: Sub, to: Partial<Sub>) {
    Object.assign(sub, to);
    expect(await deliver(event("customer.subscription.updated", sub))).toBe(200);
  }

  const row = async (owner = ANN) => (await db.pool.query("select * from subscriptions where owner = $1", [owner])).rows[0];
  const allows = (tier: "basic" | "pro" | "agency") => planGate(client, ANN, tier);
  /** Her sites the scan scheduler would look at: running, on an account whose plan is active (enqueue-scheduled-scans.ts). */
  const running = async () => {
    const { data } = await client.from("subscriptions").select("owner").eq("status", "active").throwOnError();
    const active = (data as { owner: string }[]).map((s) => s.owner);
    const sites = await readRunningSites<{ id: string; owner: string; target_url: string }>(client, active, "id, owner, target_url");
    return sites.filter((t) => t.owner === ANN).map((t) => t.target_url);
  };
  const subjects = () => emails.filter((e) => e.to === "ann@example.test").map((e) => e.subject);

  let sub: Sub;
  let paid: string;
  let bobAtStart: unknown;

  beforeAll(async () => {
    vi.stubEnv("STRIPE_WEBHOOK_SECRET", WEBHOOK_SECRET);
    vi.stubEnv("STRIPE_PRICE_BASIC", "price_basic");
    vi.stubEnv("STRIPE_PRICE_PRO", "price_pro");
    stripe = new Stripe("sk_test_not_a_real_key", { apiVersion: "2024-06-20", httpClient: Stripe.createFetchHttpClient(stripeApi), maxNetworkRetries: 0 });
    state.stripe = stripe;

    db = await createTestDb();
    api = await startPostgrest(db, PORT);
    client = api.client;
    client.auth.getUser = (async (token: string) => ({ data: { user: { id: token, email: "ann@example.test", factors: [] } }, error: null })) as never;
    state.client = client;
    await vi.waitFor(async () => {
      const { error } = await client.from("scans").select("id").limit(1);
      if (error) throw new Error(error.message);
    }, { timeout: 60_000, interval: 500 });

    await db.pool.query("insert into auth.users (id, email) values ($1, 'ann@example.test'), ($2, 'bob@example.test')", [ANN, BOB]);
    await db.pool.query("insert into subscriptions (owner, plan, status, stripe_subscription_id) values ($1, 'pro', 'active', 'sub_bob') on conflict (owner) do update set plan = 'pro', status = 'active', stripe_subscription_id = 'sub_bob'", [BOB]);
    await db.pool.query("insert into verifications (owner, domain, token, verified_at, last_checked_at, expires_at) values ($1, 'shop.test', 't', now(), now(), now() + interval '60 days')", [ANN]);
    bobAtStart = await row(BOB);
  }, 180_000);

  afterAll(async () => {
    vi.unstubAllEnvs();
    api?.stop();
    await db?.drop();
  });

  it("starts with no plan and nothing scanned", async () => {
    expect(await allows("basic")).toBe("denied");
    expect(await running()).toEqual([]);
  });

  it("starts nothing for a checkout that was opened and not paid", async () => {
    expect(await call(checkout, ANN, { plan: "basic" })).toMatchObject({ status: 200, body: { url: expect.stringContaining("https://checkout.stripe.test/") } });
    expect(await allows("basic")).toBe("denied");
  });

  it("closes the first checkout when a second is opened", async () => {
    expect((await call(checkout, ANN, { plan: "basic" })).status).toBe(200);
    expect([...sessions.values()].map((s) => s.session.status)).toEqual(["expired", "open"]);
  });

  it("refuses a payment event Stripe didn't sign", async () => {
    ({ sub, payload: paid } = pay());
    expect(await deliver(paid, "whsec_someone_else")).toBe(400);
    expect(await allows("basic")).toBe("denied");
  });

  it("asks Stripe to try again when the plan can't be saved, so a payment isn't lost", async () => {
    await db.pool.query("alter table subscriptions add constraint refuse_all check (stripe_subscription_id is null) not valid");
    try {
      expect(await deliver(paid)).toBe(500);
    } finally {
      await db.pool.query("alter table subscriptions drop constraint refuse_all");
    }
    expect(await allows("basic")).toBe("denied");
  });

  it("turns on the plan that was paid for, starts the proved site and says so", async () => {
    expect(await deliver(paid)).toBe(200);
    expect(await row()).toMatchObject({ plan: "basic", status: "active", source: "stripe", billing_period: "monthly", stripe_subscription_id: sub.id, stripe_customer_id: sub.customer, grace_until: null });
    expect((await row()).current_period_end.getTime()).toBe(ends * 1000);
    expect(await allows("basic")).toBe("ok");
    expect(await allows("pro")).toBe("denied");
    expect(await running()).toEqual(["https://shop.test"]);
    expect(subjects()).toEqual(["Welcome to Hebrides Cyber — Basic Plan"]);
  });

  it("does nothing more when Stripe sends the same event again", async () => {
    expect(await deliver(paid)).toBe(200);
    expect(subjects()).toHaveLength(1);
    expect((await db.pool.query("select 1 from audit_logs where resource_id = $1", [JSON.parse(paid).id])).rowCount).toBe(1);
  });

  it("won't sell a second subscription, and opens billing for the right customer", async () => {
    expect(await call(checkout, ANN, { plan: "pro" })).toMatchObject({ status: 409, body: { code: "already_subscribed" } });
    expect((await call(portal, ANN)).status).toBe(200);
    expect(portalCustomers).toEqual([sub.customer]);
  });

  it("follows a change of plan made in Stripe's billing page, up and down", async () => {
    const price = (id: string) => ({ items: { data: [{ price: { id, recurring: { interval: "month", interval_count: 1 } } }] } });
    // Stripe leaves the metadata naming the plan first bought.
    await change(sub, price("price_pro"));
    expect(sub.metadata.plan).toBe("basic");
    expect(await allows("pro")).toBe("ok");
    await change(sub, price("price_basic"));
    expect(await allows("pro")).toBe("denied");
    expect(await allows("basic")).toBe("ok");
    await change(sub, price("price_pro"));
  });

  const cardFails = async () => {
    await change(sub, { status: "past_due" });
    expect(await deliver(event("invoice.payment_failed", { id: "in_1", object: "invoice", subscription: sub.id }))).toBe(200);
  };

  it("keeps the plan on when a card fails, with one email and a date", async () => {
    await cardFails();
    expect(await allows("pro")).toBe("ok");
    expect(Math.round(((await row()).grace_until.getTime() - Date.now()) / DAY)).toBe(GRACE_DAYS);
    expect(subjects().slice(1)).toEqual(["Your Hebrides Cyber payment didn't go through"]);
  });

  it("forgets the failure once it's paid", async () => {
    await change(sub, { status: "active" });
    expect((await row()).grace_until).toBeNull();
    expect(await lapseExpiredGrace(client, new Date(Date.now() + 30 * DAY))).toBe(0);
    expect(await allows("pro")).toBe("ok");
  });

  it("isn't fooled by news of a failure that has been paid since", async () => {
    expect(await deliver(event("customer.subscription.updated", { ...sub, status: "past_due" }))).toBe(200);
    expect(await deliver(event("invoice.payment_failed", { id: "in_1", object: "invoice", subscription: sub.id }))).toBe(200);
    expect((await row()).grace_until).toBeNull();
  });

  it("pauses the plan and its scans when the grace period runs out, and says so once", async () => {
    await cardFails();
    expect(await lapseExpiredGrace(client, new Date(Date.now() + (GRACE_DAYS - 1) * DAY))).toBe(0);
    expect(await allows("pro")).toBe("ok");
    const after = new Date(Date.now() + (GRACE_DAYS + 1) * DAY);
    expect(await lapseExpiredGrace(client, after)).toBe(1);
    expect(await lapseExpiredGrace(client, after)).toBe(0);
    expect(await allows("basic")).toBe("denied");
    expect(await running()).toEqual([]);
    expect(subjects().slice(2)).toEqual(["Your Hebrides Cyber payment didn't go through", "Your Hebrides Cyber scans have paused"]);
  });

  it("starts everything again when a late payment goes through", async () => {
    await change(sub, { status: "active" });
    expect(await allows("pro")).toBe("ok");
    expect(await running()).toEqual(["https://shop.test"]);
  });

  it("leaves the plan on after a refund: only cancelling ends it", async () => {
    expect(await deliver(event("charge.refunded", { id: "ch_1", object: "charge", customer: sub.customer, refunded: true }))).toBe(200);
    expect(await allows("pro")).toBe("ok");
  });

  it("keeps a cancelled plan until the time paid for is up, then ends it", async () => {
    await change(sub, { cancel_at_period_end: true });
    expect(await allows("pro")).toBe("ok");
    sub.status = "canceled";
    expect(await deliver(event("customer.subscription.deleted", sub))).toBe(200);
    expect(await row()).toMatchObject({ status: "cancelled" });
    expect(await allows("basic")).toBe("denied");
    expect(await running()).toEqual([]);
  });

  it("stays off when older events arrive late", async () => {
    expect(await deliver(event("customer.subscription.updated", { ...sub, status: "active" }))).toBe(200);
    expect(await deliver(event("checkout.session.completed", JSON.parse(paid).data.object))).toBe(200);
    expect(await allows("basic")).toBe("denied");
  });

  it("can buy again, and the old subscription can't end the new one", async () => {
    expect((await call(checkout, ANN, { plan: "basic" })).status).toBe(200);
    const again = pay();
    expect(await deliver(again.payload)).toBe(200);
    expect(await deliver(event("customer.subscription.deleted", sub))).toBe(200);
    expect(await row()).toMatchObject({ plan: "basic", status: "active", stripe_subscription_id: again.sub.id });
    expect(await allows("basic")).toBe("ok");
    expect(await running()).toEqual(["https://shop.test"]);
  });

  it("never touched the other customer", async () => {
    expect(await row(BOB)).toEqual(bobAtStart);
    expect(emails.filter((e) => e.to !== "ann@example.test")).toEqual([]);
  });
});
