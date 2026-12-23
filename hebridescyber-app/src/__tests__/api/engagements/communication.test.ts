// @vitest-environment node
// Requests for a test, messages on an engagement, and the events that alert the
// customer: the customer and admin routes against an in-memory database.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiHandler, NextApiRequest, NextApiResponse } from "next";
import { fakeDb } from "@/__tests__/helpers/fakeDb";

const h = vi.hoisted(() => {
  const db: { current: null | { from: (t: string) => unknown } } = { current: null };
  return { auth: vi.fn(), requireAdmin: vi.fn(), email: vi.fn(), verified: vi.fn(), db, client: { from: (t: string) => db.current!.from(t) } };
});
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: h.auth, supabaseAdmin: h.client }));
vi.mock("@/lib/adminAuth", () => ({ requireAdmin: h.requireAdmin, supabaseAdmin: h.client }));
vi.mock("@/lib/email", async (original) => ({ ...(await original<typeof import("@/lib/email")>()), sendEmail: h.email }));
vi.mock("@/lib/engagements", async (original) => ({ ...(await original<typeof import("@/lib/engagements")>()), applyScopeChanges: h.verified }));

import requests from "@/pages/api/engagement-requests";
import adminRequests from "@/pages/api/admin/engagement-requests";
import messages from "@/pages/api/engagements/[id]/messages";
import patch from "@/pages/api/engagements/[id]/index";
import progress from "@/pages/api/admin/engagement-progress";

const EID = "e1000000-0000-4000-8000-000000000001";
const FID = "f1000000-0000-4000-8000-000000000001";
const ADMIN = "a1000000-0000-4000-8000-000000000001";
let db: ReturnType<typeof fakeDb>;

beforeEach(() => {
  vi.stubEnv("EXPLOIT_REQUESTS_ENABLED", "true");
  vi.stubEnv("CONTACT_EMAIL", "team@example.test");
  vi.spyOn(console, "error").mockImplementation(() => undefined);
  h.auth.mockReset().mockResolvedValue({ ownerId: "o1", via: "session" });
  h.requireAdmin.mockReset().mockResolvedValue(null);
  h.email.mockReset().mockResolvedValue({ ok: true });
  h.verified.mockReset().mockImplementation(async (_db, _e, _a, c: { add: Array<{ host: string }> }) => ({ status: "ok", data: { added: c.add.filter((a) => a.host.startsWith("a.")), removed: [], refused: [] } }));
  db = fakeDb(
    {
      users: [{ id: "o1", email: "owner@example.test", is_admin: false }],
      engagements: [{ id: EID, owner: "o1", reference: "ENG-1", state: "in_window", expires_at: "2099-01-01T00:00:00Z", chat_alerts: false, evidence_retention_days: 365 }],
      audit_logs: [],
    },
    { engagement_requests: { created_at: new Date().toISOString() } },
  );
  h.db.current = db;
});

async function call(handler: NextApiHandler, method: "GET" | "POST" | "PUT" | "PATCH", body?: object, query: Record<string, string> = { id: EID }) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query, body: body as Record<string, unknown> });
  await handler(req, res);
  return { status: res._getStatusCode(), json: JSON.parse(res._getData() || "{}"), raw: String(res._getData()) };
}
const asAdmin = (handler: NextApiHandler, method: "GET" | "POST" | "PUT" | "PATCH", body?: object, query?: Record<string, string>) => {
  h.requireAdmin.mockResolvedValue(ADMIN);
  h.auth.mockResolvedValue({ ownerId: ADMIN, via: "session" });
  return call(handler, method, body, query);
};
const asCustomer = (handler: NextApiHandler, method: "GET" | "POST", body?: object) => {
  h.requireAdmin.mockResolvedValue(null);
  h.auth.mockResolvedValue({ ownerId: "o1", via: "session" });
  return call(handler, method, body);
};
const emails = () => h.email.mock.calls.map((c) => c[0] as { to: string; subject: string; html: string });
const SEND = { action: "send", organisation: "Acme", systems: ["A.example", "a.example", "https://b.example/shop"], goal: "Can one customer see another's orders?" };

describe("asking for a test", () => {
  it("stores the request, tells our team, and starts nothing", async () => {
    expect((await call(requests, "POST", SEND)).status).toBe(201);
    expect(db.tables.engagement_requests).toMatchObject([{ owner: "o1", status: "open", systems: ["a.example", "b.example"] }]);
    expect(db.tables.engagements).toHaveLength(1);
    expect(emails()).toMatchObject([{ to: "team@example.test" }]);
    expect(emails()[0].html).not.toMatch(/example\/shop|a\.example|orders/);
    const list = await call(requests, "GET");
    expect(list.json).toMatchObject({ enabled: true, requests: [{ status: "open" }] });
    expect(list.raw).not.toContain('"owner"');
    expect((await call(requests, "POST", SEND)).status).toBe(409);
  });

  it("is off unless switched on", async () => {
    vi.stubEnv("EXPLOIT_REQUESTS_ENABLED", "");
    db.failing.engagement_requests = { message: "no such table" };
    expect((await call(requests, "GET")).json).toEqual({ enabled: false, requests: [] });
    expect((await call(requests, "POST", SEND)).status).toBe(404);
  });

  it("can be cancelled by its owner only, and not to flood us", async () => {
    for (let i = 0; i < 3; i++) {
      const { json } = await call(requests, "POST", SEND);
      h.auth.mockResolvedValueOnce({ ownerId: "o2", via: "session" });
      expect((await call(requests, "POST", { action: "cancel", requestId: json.id })).status).toBe(409);
      expect((await call(requests, "POST", { action: "cancel", requestId: json.id })).status).toBe(200);
    }
    expect((await call(requests, "POST", SEND)).status).toBe(429);
  });

  it.each([
    ["an address we can't read", { systems: ["not a host!"] }, 400],
    ["a password", { goal: "Log in with password=hunter22" }, 400],
    ["no systems", { systems: [] }, 400],
  ])("refuses %s", async (_what, over, status) => {
    expect((await call(requests, "POST", { ...SEND, ...over })).status).toBe(status);
    expect(db.tables.engagement_requests ?? []).toHaveLength(0);
  });

  it("needs a logged-in session, and hides what went wrong", async () => {
    h.auth.mockResolvedValueOnce(null);
    expect((await call(requests, "GET")).status).toBe(401);
    h.auth.mockResolvedValueOnce({ ownerId: "o1", via: "api_key" });
    expect((await call(requests, "GET")).status).toBe(403);
    expect((await call(requests, "PUT")).status).toBe(405);
    db.failing.engagement_requests = { message: "secret detail" };
    const r = await call(requests, "GET");
    expect(r.status).toBe(500);
    expect(r.raw).not.toContain("secret detail");
  });
});

describe("answering a request", () => {
  const ask = async () => (await call(requests, "POST", SEND)).json.id as string;

  it("books an ordinary engagement with only the proved systems in scope", async () => {
    const requestId = await ask();
    expect((await asAdmin(adminRequests, "GET")).json.requests).toMatchObject([{ owner_email: "owner@example.test" }]);
    const { status, json } = await asAdmin(adminRequests, "POST", { requestId, action: "book", reference: "ENG-2" });
    expect(status).toBe(201);
    expect(json.notAdded).toEqual(["b.example"]);
    const booked = db.tables.engagements.find((e) => e.id === json.engagementId);
    expect(booked).toMatchObject({ owner: "o1", reference: "ENG-2", customer_name: "Acme", created_by: ADMIN });
    // No state, dates or approval are set: the database makes it `booked`.
    expect(booked).not.toHaveProperty("state");
    expect(db.tables.engagement_requests[0]).toMatchObject({ status: "booked", engagement_id: json.engagementId });
    expect((await asAdmin(adminRequests, "POST", { requestId, action: "book", reference: "ENG-3" })).status).toBe(409);
    expect(emails().at(-1)).toMatchObject({ to: "owner@example.test" });
  });

  it("goes back to open when booking fails", async () => {
    const requestId = await ask();
    db.failing.engagements = { code: "23505", message: "duplicate" };
    expect((await asAdmin(adminRequests, "POST", { requestId, action: "book", reference: "ENG-1" })).status).toBe(409);
    expect(db.tables.engagement_requests[0]).toMatchObject({ status: "open", answered_by: null });
    db.failing.engagements = { message: "down" };
    expect((await asAdmin(adminRequests, "POST", { requestId, action: "book", reference: "ENG-9" })).status).toBe(500);
  });

  it("declines with a reason the customer can read", async () => {
    const requestId = await ask();
    expect((await asAdmin(adminRequests, "POST", { requestId, action: "decline", reason: "password=hunter22" })).status).toBe(400);
    expect((await asAdmin(adminRequests, "POST", { requestId, action: "decline", reason: "We're full until March." })).status).toBe(200);
    expect((await asCustomer(requests, "GET")).json.requests).toMatchObject([{ status: "declined", answer: "We're full until March." }]);
    expect((await asAdmin(adminRequests, "POST", { requestId, action: "decline", reason: "Again" })).status).toBe(409);
  });

  it("is for admins", async () => {
    expect((await call(adminRequests, "GET")).status).toBe(403);
    expect((await asAdmin(adminRequests, "PUT")).status).toBe(405);
    db.failing.engagement_requests = { message: "down" };
    expect((await asAdmin(adminRequests, "GET")).status).toBe(500);
    for (const body of [{ action: "book", reference: "R" }, { action: "decline", reason: "R" }]) expect((await asAdmin(adminRequests, "POST", { requestId: EID, ...body })).status).toBe(500);
  });
});

describe("messages", () => {
  it("go both ways, with one email until they are read, and never the text in it", async () => {
    expect((await asCustomer(messages, "POST", { action: "send", body: "The shop is slow" })).status).toBe(201);
    await asCustomer(messages, "POST", { action: "send", body: "Still slow" });
    expect(emails()).toHaveLength(1);
    expect(emails()[0]).toMatchObject({ to: "team@example.test" });
    expect(emails()[0].html).not.toContain("slow");

    const { created_at } = db.tables.engagement_messages.at(-1)!;
    await asAdmin(messages, "POST", { action: "read", upTo: created_at });
    await asAdmin(messages, "POST", { action: "send", body: "We've paused" });
    expect(emails().at(-1)).toMatchObject({ to: "owner@example.test" });
    await asCustomer(messages, "POST", { action: "send", body: "Thanks" });
    expect(emails()).toHaveLength(3);

    const { json } = await asCustomer(messages, "GET");
    expect(json.messages.map((m: { from_team: boolean; body: string }) => [m.from_team, m.body])).toEqual([[false, "The shop is slow"], [false, "Still slow"], [true, "We've paused"], [false, "Thanks"]]);
    expect(JSON.stringify(db.tables.audit_logs)).not.toContain("slow");
  });

  it("refuse passwords, strangers, and an endless conversation", async () => {
    expect((await asCustomer(messages, "POST", { action: "send", body: "The password is Winter2026!" })).status).toBe(400);
    h.auth.mockResolvedValue({ ownerId: "o2", via: "session" });
    expect((await call(messages, "GET")).status).toBe(404);
    expect((await call(messages, "POST", { action: "send", body: "Hi" })).status).toBe(404);
    expect((await call(messages, "PUT")).status).toBe(405);
    db.tables.engagement_messages = Array.from({ length: 500 }, (_, i) => ({ id: String(i), engagement_id: EID }));
    expect((await asCustomer(messages, "POST", { action: "send", body: "Hi" })).status).toBe(409);
  });

  it("chat alerts are the customer's choice alone", async () => {
    expect((await asAdmin(messages, "POST", { action: "chat_alerts", on: true })).status).toBe(403);
    expect((await asCustomer(messages, "POST", { action: "chat_alerts", on: true })).status).toBe(200);
    expect((await asCustomer(messages, "GET")).json.chatAlerts).toBe(true);
  });

  it.each(["engagement_messages", "engagement_alerts"])("give away nothing when %s fails", async (table) => {
    db.failing[table] = { message: "secret detail" };
    const r = await asCustomer(messages, "GET");
    expect(r.status).toBe(500);
    expect(r.raw).not.toContain("secret detail");
    if (table === "engagement_messages") for (const body of [{ action: "read", upTo: "2026-12-20T09:00:00Z" }, { action: "send", body: "Hi" }]) expect((await asCustomer(messages, "POST", body)).status).toBe(500);
  });
});

describe("the end of a conversation", () => {
  it("leaves a message the reader hadn't been shown unread", async () => {
    await asAdmin(messages, "POST", { action: "send", body: "First" });
    const upTo = String(db.tables.engagement_messages[0].created_at);
    db.tables.engagement_messages.push({ ...db.tables.engagement_messages[0], id: "later", created_at: new Date(Date.parse(upTo) + 5000).toISOString() });
    await asCustomer(messages, "POST", { action: "read", upTo });
    expect(db.tables.engagement_messages.map((m) => m.read_at !== null)).toEqual([true, false]);
  });

  it("comes with the evidence date, after which nothing new is taken", async () => {
    expect((await asCustomer(messages, "GET")).json.closed).toBe(false);
    Object.assign(db.tables.engagements[0], { state: "closed", closed_at: "2025-01-01T00:00:00Z" });
    expect((await asCustomer(messages, "GET")).json.closed).toBe(true);
    const refused = await asCustomer(messages, "POST", { action: "send", body: "Hello?" });
    expect(refused.status).toBe(409);
    expect(db.tables.engagement_messages ?? []).toHaveLength(0);
  });
});

describe("events that alert the customer", () => {
  it("testing starting", async () => {
    Object.assign(db.tables.engagements[0], { state: "authorised", window_start: "2020-01-01T00:00:00Z", window_end: "2098-01-01T00:00:00Z" });
    expect((await asAdmin(patch, "PATCH", { to: "in_window" })).status).toBe(200);
    expect(db.tables.engagement_alerts).toMatchObject([{ event: "testing_started", sent_to: ["email"] }]);
  });

  it.each([
    ["critical", 1],
    ["high", 0],
  ])("a confirmed %s finding: %i alert(s)", async (severity, count) => {
    db.tables.engagement_findings = [{ id: FID, engagement_id: EID, status: "draft", severity, title: "Orders are open to anyone" }];
    expect((await asAdmin(progress, "POST", { engagementId: EID, action: "edit_finding", findingId: FID, status: "confirmed" })).status).toBe(200);
    expect(db.tables.engagement_alerts ?? []).toHaveLength(count);
    expect(JSON.stringify(h.email.mock.calls)).not.toContain("Orders are open");
  });

  it("a confirmed finding later found to be critical", async () => {
    db.tables.engagement_findings = [{ id: FID, engagement_id: EID, status: "confirmed", severity: "high", title: "T" }];
    await asAdmin(progress, "POST", { engagementId: EID, action: "edit_finding", findingId: FID, changes: { severity: "critical" } });
    expect(db.tables.engagement_alerts).toMatchObject([{ event: "critical_finding", subject: FID }]);
  });
});
