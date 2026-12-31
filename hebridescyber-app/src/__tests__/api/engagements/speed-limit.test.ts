// Changing a test's speed limit: who may, what is recorded, and who is told. Which
// way it may move is decided, and tested, in the database (tests/db/speedLimit.db.test.ts).
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import { fakeDb } from "../../helpers/fakeDb";

const h = vi.hoisted(() => {
  const now: { db: unknown; user: string; via: "session" | "api_key"; admin: string | null } = { db: null, user: "", via: "session", admin: null };
  const client = new Proxy({}, { get: (_t, p) => (now.db as Record<string | symbol, unknown>)[p] });
  return { now, client, sendEmail: vi.fn() };
});
vi.mock("@/lib/supabaseAdmin", () => ({ supabaseAdmin: h.client, getSupabaseAdmin: () => h.client }));
vi.mock("@/lib/apiAuth", () => ({ supabaseAdmin: h.client, authenticateApiRequest: async () => (h.now.user ? { ownerId: h.now.user, via: h.now.via } : null) }));
vi.mock("@/lib/adminAuth", () => ({ supabaseAdmin: h.client, requireAdmin: async () => h.now.admin }));
vi.mock("@/lib/email", async (o) => ({ ...(await o<object>()), sendEmail: h.sendEmail }));

import handler from "@/pages/api/engagements/[id]/speed-limit";

const E1 = "e0000001-0000-4000-8000-000000000001";
const OWNER = "c0000001-0000-4000-8000-000000000001";
const ADMIN = "a0000001-0000-4000-8000-000000000001";
const TESTER = "b0000001-0000-4000-8000-000000000001";
let db: ReturnType<typeof fakeDb>;
let asked: Record<string, unknown>[];
let answer: Record<string, unknown>;

async function call(body: object = { perSecond: 3 }, method: "PUT" | "GET" = "PUT", id = E1) {
  const { req, res } = createMocks({ method, query: { id }, body });
  await handler(req as never, res as never);
  return { status: res._getStatusCode(), json: res._getData() ? JSON.parse(res._getData()) : null };
}
const mailTo = () => h.sendEmail.mock.calls.map(([m]) => (m as { to: string }).to).sort();
const state = (s: string) => {
  db.tables.engagements[0].state = s;
};

beforeEach(() => {
  h.sendEmail.mockReset().mockResolvedValue({ ok: true });
  vi.stubEnv("CONTACT_EMAIL", "team@example.test");
  Object.assign(h.now, { user: OWNER, via: "session", admin: null });
  asked = [];
  answer = { outcome: "set", was: 5 };
  db = fakeDb({
    users: [{ id: OWNER, email: "cara@customer.test" }, { id: TESTER, email: "tess@example.test" }],
    engagements: [{ id: E1, owner: OWNER, reference: "ENG-1", state: "in_window" }],
    engagement_tester_access: [{ engagement_id: E1, tester_id: TESTER, ends_at: new Date(Date.now() + 86_400_000).toISOString(), removed_at: null }],
    audit_logs: [],
  });
  db.functions.set_engagement_speed_limit = (args) => (asked.push(args), answer);
  h.now.db = db;
});

describe("PUT /api/engagements/{id}/speed-limit", () => {
  it("lets the customer lower it while testing runs, records it, and tells us and the testers", async () => {
    expect(await call()).toEqual({ status: 200, json: { perSecond: 3 } });
    expect(asked).toEqual([{ p_engagement_id: E1, p_by: OWNER, p_per_second: 3 }]);
    expect(db.tables.audit_logs).toEqual([expect.objectContaining({ action: "engagement.speed_limit_changed", actor: OWNER, metadata: expect.objectContaining({ from: 5, to: 3 }) })]);
    expect(mailTo()).toEqual(["team@example.test", "tess@example.test"]);
  });

  it("lets an admin, and tells the customer once the test is authorised", async () => {
    Object.assign(h.now, { user: ADMIN, admin: ADMIN });
    expect((await call()).status).toBe(200);
    expect(asked[0].p_by).toBe(ADMIN);
    expect(mailTo()).toEqual(["cara@customer.test", "tess@example.test"]);
    h.sendEmail.mockClear();
    state("scoped");
    expect((await call({ perSecond: null })).json).toEqual({ perSecond: null });
    expect(mailTo()).toEqual([]);
  });

  it("looks to anyone else like there is no such test", async () => {
    h.now.user = "d0000001-0000-4000-8000-000000000001";
    const other = await call();
    expect(other.status).toBe(404);
    expect((await call({ perSecond: 3 }, "PUT", "not-an-id")).json).toEqual(other.json);
    expect(asked).toEqual([]);
  });

  it("refuses an API key, someone not signed in, another method and a number out of range", async () => {
    h.now.via = "api_key";
    expect((await call()).status).toBe(403);
    h.now.user = "";
    expect((await call()).status).toBe(401);
    expect((await call({}, "GET")).status).toBe(405);
    Object.assign(h.now, { user: OWNER, via: "session" });
    for (const perSecond of [0, 51, 1.5, "3", undefined]) expect((await call({ perSecond })).status).toBe(400);
    expect(asked).toEqual([]);
  });

  it("says why it can't move, and records and sends nothing", async () => {
    answer = { outcome: "not_lower", was: 5 };
    expect(await call()).toEqual({ status: 409, json: { error: "Once a test is authorised, its speed limit can only be lowered.", perSecond: 5 } });
    state("scoped");
    expect((await call()).json.error).toMatch(/To raise or remove it, ask us/);
    answer = { outcome: "over" };
    expect((await call()).status).toBe(409);
    answer = { outcome: "not_found" };
    expect((await call()).status).toBe(404);
    answer = { outcome: "same", was: 3 };
    expect((await call()).status).toBe(200);
    expect([db.tables.audit_logs, mailTo()]).toEqual([[], []]);
  });
});
