// Taking one system out of a running test: who may, what is recorded, and who is
// told. The database step itself is tested in tests/db/takeSystemOut.db.test.ts.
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

import handler from "@/pages/api/engagements/[id]/take-out";

const E1 = "e0000001-0000-4000-8000-000000000001";
const OWNER = "c0000001-0000-4000-8000-000000000001";
const ADMIN = "a0000001-0000-4000-8000-000000000001";
const TESTER = "b0000001-0000-4000-8000-000000000001";
const GONE = "b0000002-0000-4000-8000-000000000001";
const soon = (days: number) => new Date(Date.now() + days * 86_400_000).toISOString();
let db: ReturnType<typeof fakeDb>;
let asked: Record<string, unknown>[];
let answer: Record<string, unknown>;

async function call(body: object = { host: "a.example" }, method: "POST" | "GET" = "POST", id = E1) {
  const { req, res } = createMocks({ method, query: { id }, body });
  await handler(req as never, res as never);
  return { status: res._getStatusCode(), json: res._getData() ? JSON.parse(res._getData()) : null };
}
const mailTo = () => h.sendEmail.mock.calls.map(([m]) => (m as { to: string }).to).sort();

beforeEach(() => {
  h.sendEmail.mockReset().mockResolvedValue({ ok: true });
  vi.stubEnv("CONTACT_EMAIL", "team@example.test");
  Object.assign(h.now, { user: OWNER, via: "session", admin: null });
  asked = [];
  answer = { outcome: "taken_out", authorisations_revoked: 1, simulations_withdrawn: 2, sign_ins_erased: 3 };
  db = fakeDb({
    users: [{ id: OWNER, email: "cara@customer.test" }, { id: TESTER, email: "tess@example.test" }, { id: GONE, email: "gone@example.test" }],
    engagements: [{ id: E1, owner: OWNER, reference: "ENG-1", state: "in_window" }],
    engagement_tester_access: [
      { engagement_id: E1, tester_id: TESTER, ends_at: soon(2), removed_at: null },
      { engagement_id: E1, tester_id: GONE, ends_at: soon(2), removed_at: soon(-1) },
      { engagement_id: E1, tester_id: GONE, ends_at: soon(-1), removed_at: null },
    ],
    audit_logs: [],
  });
  db.functions.take_system_out = (args) => (asked.push(args), answer);
  h.now.db = db;
});

describe("POST /api/engagements/{id}/take-out", () => {
  it("lets the customer do it, records it, and tells us and the testers on it now", async () => {
    const r = await call({ host: " A.Example ", reason: "Busy week" });
    expect(r).toEqual({ status: 200, json: { takenOut: "a.example", authorisationsRevoked: 1, signInsErased: 3 } });
    expect(asked).toEqual([{ p_engagement_id: E1, p_host: "a.example", p_reason: "Busy week", p_by: OWNER }]);
    expect(db.tables.audit_logs).toEqual([expect.objectContaining({ action: "engagement_scope.taken_out", actor: OWNER, metadata: expect.objectContaining({ host: "a.example", reason: "Busy week", sign_ins_erased: 3 }) })]);
    expect(mailTo()).toEqual(["team@example.test", "tess@example.test"]);
    expect(JSON.stringify(h.sendEmail.mock.calls)).not.toMatch(/a\.example|Busy week/i);
  });

  it("lets an admin do it, and tells the customer", async () => {
    Object.assign(h.now, { user: ADMIN, admin: ADMIN });
    expect((await call()).status).toBe(200);
    expect(asked[0].p_by).toBe(ADMIN);
    expect(mailTo()).toEqual(["cara@customer.test", "tess@example.test"]);
  });

  it("still counts as done when nobody can be told", async () => {
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    h.sendEmail.mockRejectedValue(new Error("mail down"));
    db.failing.engagement_tester_access = { message: "db down" };
    expect((await call()).status).toBe(200);
  });

  it("asked twice, says so quietly: no second record and no second email", async () => {
    answer = { outcome: "already_out", authorisations_revoked: 0, simulations_withdrawn: 0, sign_ins_erased: 0 };
    expect((await call()).status).toBe(200);
    expect(db.tables.audit_logs).toEqual([]);
    expect(h.sendEmail).not.toHaveBeenCalled();
  });

  it.each([
    [{ outcome: "not_running", state: "reported" }, 409],
    [{ outcome: "not_listed" }, 404],
    [{ outcome: "not_found" }, 404],
  ])("%j is %i, with nothing recorded or sent", async (a, status) => {
    answer = a;
    expect((await call()).status).toBe(status);
    expect(db.tables.audit_logs).toEqual([]);
    expect(h.sendEmail).not.toHaveBeenCalled();
  });

  it("never reaches the database for something that isn't one system", async () => {
    for (const host of ["*.example", "https://a.example", "a.example/path"]) expect((await call({ host })).status).toBe(404);
    expect((await call({})).status).toBe(400);
    expect(asked).toEqual([]);
  });

  it("someone else's engagement looks like one that isn't there, to a tester on it too", async () => {
    h.now.user = TESTER;
    expect((await call()).status).toBe(404);
    expect((await call({ host: "a.example" }, "POST", "nope")).status).toBe(404);
    expect(asked).toEqual([]);
  });

  it("needs a signed-in session", async () => {
    h.now.via = "api_key";
    expect((await call()).status).toBe(403);
    h.now.user = "";
    expect((await call()).status).toBe(401);
    expect((await call({}, "GET")).status).toBe(405);
  });

  it("says it failed when the database does, without the database's words", async () => {
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    db.failing.take_system_out = { message: "relation secret_thing" };
    const r = await call();
    expect(r.status).toBe(500);
    expect(JSON.stringify(r.json)).not.toContain("secret_thing");
    db.failing.take_system_out = { code: "PGRST202", message: "x" };
    expect((await call()).status).toBe(503);
  });
});
