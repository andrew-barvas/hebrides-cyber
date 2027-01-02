// @vitest-environment node
// A quote for a test: sent by us, answered by the customer, against an in-memory
// database. The database's own rules are in tests/db/engagementQuotes.db.test.ts.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiHandler, NextApiRequest, NextApiResponse } from "next";
import { fakeDb } from "@/__tests__/helpers/fakeDb";
import { dayAfter } from "@/lib/engagementQuoteRules";

const h = vi.hoisted(() => {
  const db: { current: null | { from: (t: string) => unknown } } = { current: null };
  return { auth: vi.fn(), requireAdmin: vi.fn(), email: vi.fn(), scope: vi.fn(), pdf: vi.fn(), db, client: { from: (t: string) => db.current!.from(t) } };
});
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: h.auth, supabaseAdmin: h.client }));
vi.mock("@/lib/adminAuth", () => ({ requireAdmin: h.requireAdmin, supabaseAdmin: h.client }));
vi.mock("@/lib/email", async (original) => ({ ...(await original<typeof import("@/lib/email")>()), sendEmail: h.email }));
vi.mock("@/lib/engagements", async (original) => ({ ...(await original<typeof import("@/lib/engagements")>()), applyScopeChanges: h.scope }));
vi.mock("@/lib/htmlPdf", () => ({ renderHtmlPdf: h.pdf }));

import requests from "@/pages/api/engagement-requests";
import adminRequests from "@/pages/api/admin/engagement-requests";

const ADMIN = "a1000000-0000-4000-8000-000000000001";
const RID = "b1000000-0000-4000-8000-000000000001";
const QUOTE = { requestId: RID, action: "quote", reference: "ENG-7", systems: ["https://A.example/shop", "c.example"], includes: "Testing and a report", days: 2.5, pricePence: 400_000, vat: "extra", validUntil: dayAfter(30) };
let db: ReturnType<typeof fakeDb>;

beforeEach(() => {
  vi.stubEnv("EXPLOIT_REQUESTS_ENABLED", "true");
  vi.stubEnv("CONTACT_EMAIL", "team@example.test");
  vi.spyOn(console, "error").mockImplementation(() => undefined);
  h.requireAdmin.mockReset();
  h.email.mockReset().mockResolvedValue({ ok: true });
  h.pdf.mockReset().mockResolvedValue(Buffer.from("%PDF"));
  h.scope.mockReset().mockImplementation(async (_db, _e, _a, c: { add: Array<{ host: string }> }) => ({ status: "ok", data: { added: c.add.filter((a) => a.host.startsWith("a.")), removed: [], refused: [] } }));
  db = fakeDb({
    users: [{ id: "o1", email: "owner@example.test", is_admin: false }],
    engagement_requests: [{ id: RID, owner: "o1", status: "open", organisation: "Acme", systems: ["a.example", "b.example"], goal: "G", timing: "", answer: "", engagement_id: null, created_at: new Date().toISOString() }],
    engagement_quotes: [],
    engagements: [],
    audit_logs: [],
  });
  h.db.current = db;
});

async function call(handler: NextApiHandler, method: "GET" | "POST", body?: object, query: Record<string, string> = {}) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query, body: body as Record<string, unknown> });
  await handler(req, res);
  const raw = String(res._getData() || "{}");
  return { status: res._getStatusCode(), json: raw.startsWith("{") ? JSON.parse(raw) : null, raw };
}
const asAdmin = (method: "GET" | "POST", body?: object) => {
  h.requireAdmin.mockResolvedValue(ADMIN);
  return call(adminRequests, method, body);
};
const as = (owner: string, method: "GET" | "POST", body?: object, query?: Record<string, string>) => {
  h.auth.mockResolvedValue({ ownerId: owner, via: "session" });
  return call(requests, method, body, query);
};
const quotes = () => db.tables.engagement_quotes;
const send = async (over: object = {}) => (await asAdmin("POST", { ...QUOTE, ...over })).json.quoteId as string;
const accept = (quoteId: string, owner = "o1") => as(owner, "POST", { action: "accept_quote", quoteId, name: "Sam Owner" });
const emails = () => h.email.mock.calls.map((c) => c[0] as { to: string; subject: string; html: string });

describe("sending a quote", () => {
  it("shows the customer the price, and not our own notes on it", async () => {
    const quoteId = await send();
    expect(quotes()).toMatchObject([{ id: quoteId, owner: "o1", request_id: RID, status: "sent", systems: ["a.example", "c.example"], sent_by: ADMIN, price_pence: 400_000 }]);
    expect(emails()).toMatchObject([{ to: "owner@example.test" }]);
    // The price stays on the page, behind the sign-in.
    expect(emails()[0].html).not.toMatch(/4,?000|a\.example/);
    const { json } = await as("o1", "GET");
    expect(json.requests[0].quote).toMatchObject({ id: quoteId, price_pence: 400_000, reference: "ENG-7" });
    for (const key of ["sent_by", "scan_profile", "owner"]) expect(json.requests[0].quote).not.toHaveProperty(key);
    expect((await as("o2", "GET")).json.requests).toEqual([]);
    expect((await asAdmin("GET")).json.requests[0].quote).toMatchObject({ id: quoteId, scan_profile: "exposure" });
  });

  it("replaces one that isn't answered, so the old price can't be accepted", async () => {
    const first = await send();
    const second = await send({ pricePence: 500_000 });
    expect(quotes().map((q) => q.status)).toEqual(["withdrawn", "sent"]);
    Object.assign(quotes()[0], { sent_at: "2026-01-01T00:00:00Z" });
    expect((await as("o1", "GET")).json.requests[0].quote.id).toBe(second);
    expect((await accept(first)).status).toBe(409);
    expect(db.tables.engagements).toHaveLength(0);
    expect((await accept(second)).status).toBe(201);
  });

  it("stops at twenty for one request", async () => {
    db.tables.engagement_quotes = Array.from({ length: 20 }, (_, i) => ({ id: `q${i}`, request_id: RID, owner: "o1", status: "declined" }));
    expect((await asAdmin("POST", QUOTE)).status).toBe(409);
  });

  it.each([
    [{ pricePence: 0 }, 400],
    [{ pricePence: 10.5 }, 400],
    [{ days: 0.3 }, 400],
    [{ vat: "maybe" }, 400],
    [{ validUntil: dayAfter(0) }, 400],
    [{ validUntil: dayAfter(91) }, 400],
    [{ systems: ["not a host!"] }, 400],
    [{ includes: "password=hunter22" }, 400],
    [{ requestId: "b1000000-0000-4000-8000-000000000009" }, 409],
  ])("refuses %j", async (over, status) => {
    expect((await asAdmin("POST", { ...QUOTE, ...over })).status).toBe(status);
    expect(quotes()).toHaveLength(0);
    expect(h.email).not.toHaveBeenCalled();
  });

  it("refuses a reference that is taken, and sends nothing while requests are off", async () => {
    db.tables.engagements = [{ id: "e1", owner: "o1", reference: "ENG-7" }];
    expect((await asAdmin("POST", QUOTE)).status).toBe(409);
    db.tables.engagements = [];
    vi.stubEnv("EXPLOIT_REQUESTS_ENABLED", "");
    expect((await asAdmin("POST", QUOTE)).status).toBe(409);
    expect(quotes()).toHaveLength(0);
  });

  it("is for admins only", async () => {
    h.requireAdmin.mockResolvedValue(null);
    for (const body of [QUOTE, { requestId: RID, action: "withdraw_quote" }]) expect((await call(adminRequests, "POST", body)).status).toBe(403);
  });

  it("can be taken back until it is answered", async () => {
    const quoteId = await send();
    expect((await asAdmin("POST", { requestId: RID, action: "withdraw_quote" })).status).toBe(200);
    expect((await asAdmin("POST", { requestId: RID, action: "withdraw_quote" })).status).toBe(409);
    expect((await accept(quoteId)).status).toBe(409);
    expect((await as("o1", "GET")).json.requests[0].quote).toBeNull();
    expect((await as("o1", "GET", undefined, { pdf: quoteId })).status).toBe(410);
  });
});

describe("accepting a quote", () => {
  it("books the test for the systems in the price, and authorises nothing", async () => {
    const quoteId = await send();
    h.email.mockClear();
    const { status, json } = await accept(quoteId);
    expect(status).toBe(201);
    expect(json.notAdded).toEqual(["c.example"]);
    const [booked] = db.tables.engagements;
    // The admin who set the details counts as its author, so can't be the only one to authorise it.
    expect(booked).toMatchObject({ id: json.engagementId, owner: "o1", reference: "ENG-7", customer_name: "Acme", scan_profile: "exposure", created_by: ADMIN });
    for (const key of ["state", "window_start", "approved_by", "contract_document_ref", "roe_signed_at"]) expect(booked).not.toHaveProperty(key);
    expect(db.tables.engagement_requests[0]).toMatchObject({ status: "booked", engagement_id: json.engagementId });
    expect(quotes()[0]).toMatchObject({ status: "accepted", accepted_name: "Sam Owner", answered_by: "o1" });
    expect(emails().map((e) => e.to).sort()).toEqual(["owner@example.test", "team@example.test"]);
    expect(db.tables.audit_logs.map((a) => a.action)).toEqual(expect.arrayContaining(["engagement_quote.sent", "engagement.created", "engagement_request.booked", "engagement_quote.accepted"]));
    expect((await asAdmin("GET")).json).toMatchObject({ requests: [], accepted: [{ id: quoteId, owner_email: "owner@example.test" }] });
    // Once only.
    expect((await accept(quoteId)).status).toBe(409);
    expect(db.tables.engagements).toHaveLength(1);
  });

  it("is refused after the last day, and for anybody else", async () => {
    const quoteId = await send();
    expect((await accept(quoteId, "o2")).status).toBe(409);
    expect((await as("o2", "POST", { action: "decline_quote", quoteId })).status).toBe(409);
    expect((await as("o2", "GET", undefined, { pdf: quoteId })).status).toBe(404);
    quotes()[0].valid_until = dayAfter(-1);
    expect((await accept(quoteId)).status).toBe(409);
    expect(quotes()[0].status).toBe("sent");
    expect(db.tables.engagements).toHaveLength(0);
  });

  it("agrees nothing when the test can't be booked, and tells us", async () => {
    const quoteId = await send();
    h.email.mockClear();
    db.failing.engagements = { code: "23505", message: "secret detail" };
    const r = await accept(quoteId);
    expect(r.status).toBe(500);
    expect(r.raw).not.toContain("secret detail");
    expect(r.json.error).toMatch(/nothing has been agreed/);
    expect(quotes()[0]).toMatchObject({ status: "sent", accepted_name: null });
    expect(db.tables.engagement_requests[0].status).toBe("open");
    expect(emails()).toMatchObject([{ to: "team@example.test" }]);
  });

  it("doesn't say nothing was agreed when it couldn't be undone", async () => {
    const quoteId = await send();
    h.email.mockClear();
    // The engagement fails, and from then on so does putting the request back.
    const from = db.from;
    db.from = (table) => {
      if (table === "engagements") db.failing.engagement_requests = { message: "down" };
      return from(table);
    };
    db.failing.engagements = { message: "down" };
    const r = await accept(quoteId);
    expect(r.status).toBe(500);
    expect(r.json.error).not.toMatch(/agreed/);
    expect(emails()[0].subject).toMatch(/Check it by hand/);
  });

  it("is refused once the request is closed", async () => {
    const quoteId = await send();
    db.tables.engagement_requests[0].status = "cancelled";
    expect((await accept(quoteId)).status).toBe(409);
    expect(db.tables.engagements).toHaveLength(0);
  });

  it("needs a name, a session, and requests to be on", async () => {
    const quoteId = await send();
    expect((await as("o1", "POST", { action: "accept_quote", quoteId, name: " " })).status).toBe(400);
    h.auth.mockResolvedValue({ ownerId: "o1", via: "api_key" });
    expect((await call(requests, "POST", { action: "accept_quote", quoteId, name: "Sam" })).status).toBe(403);
    vi.stubEnv("EXPLOIT_REQUESTS_ENABLED", "");
    expect((await accept(quoteId)).status).toBe(404);
  });
});

describe("the rest", () => {
  it("lets them turn it down, and us send another", async () => {
    const quoteId = await send();
    expect((await as("o1", "POST", { action: "decline_quote", quoteId, reason: "password=hunter22" })).status).toBe(400);
    expect((await as("o1", "POST", { action: "decline_quote", quoteId, reason: "Too much" })).status).toBe(200);
    expect((await asAdmin("GET")).json.requests[0]).toMatchObject({ status: "open", quote: { status: "declined", decline_reason: "Too much" } });
    expect((await accept(quoteId)).status).toBe(409);
    expect(await send()).toBeTruthy();
  });

  it.each([
    ["the customer cancels", () => as("o1", "POST", { action: "cancel", requestId: RID })],
    ["we decline the request", () => asAdmin("POST", { requestId: RID, action: "decline", reason: "Full" })],
    ["we book it by hand", () => asAdmin("POST", { requestId: RID, action: "book", reference: "ENG-8" })],
  ])("takes the quote back when %s", async (_what, act) => {
    const quoteId = await send();
    expect((await act()).status).toBeLessThan(300);
    expect(quotes()[0].status).toBe("withdrawn");
    expect((await accept(quoteId)).status).toBe(409);
  });

  it("makes a PDF for the customer", async () => {
    const quoteId = await send();
    expect((await as("o1", "GET", undefined, { pdf: quoteId })).raw).toContain("%PDF");
    expect(h.pdf.mock.calls[0][0]).toContain("£4,000 plus VAT");
    expect((await as("o1", "GET", undefined, { pdf: "nope" })).status).toBe(404);
    h.pdf.mockRejectedValue(new Error("secret detail"));
    const r = await as("o1", "GET", undefined, { pdf: quoteId });
    expect(r.status).toBe(500);
    expect(r.raw).not.toContain("secret detail");
  });

  it("answers 500, without the reason for customers, when quotes can't be read or saved", async () => {
    const quoteId = await send();
    db.failing.engagement_quotes = { message: "secret detail" };
    for (const r of [await as("o1", "GET"), await as("o1", "GET", undefined, { pdf: quoteId }), await accept(quoteId), await as("o1", "POST", { action: "decline_quote", quoteId })]) {
      expect(r.status).toBe(500);
      expect(r.raw).not.toContain("secret detail");
    }
    for (const r of [await asAdmin("GET"), await asAdmin("POST", QUOTE), await asAdmin("POST", { requestId: RID, action: "withdraw_quote" })]) expect(r.status).toBe(500);
    db.failing.engagement_requests = { message: "down" };
    for (const body of [QUOTE, { requestId: RID, action: "withdraw_quote" }]) expect((await asAdmin("POST", body)).status).toBe(500);
  });
});
