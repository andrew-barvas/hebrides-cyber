// @vitest-environment node
// Two customers, each with a tester of their own (migration 172), against real
// Postgres and PostgREST: each tester does their work, tries the other customer's
// engagement and everything only an admin may do, and is then taken off. The
// refusals for every route are in src/__tests__/api/tester-access.test.ts.
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { NextApiHandler } from "next";
import type { SupabaseClient } from "@supabase/supabase-js";
import { createMocks } from "node-mocks-http";
import { fakeBucket, jpegDataUrl } from "@/__tests__/helpers/screenshots";
import { DB_TESTS_ENABLED, createTestDb, type TestDb } from "./harness";
import { POSTGREST_BIN, startPostgrest, type Postgrest } from "./postgrest";

const { state } = vi.hoisted(() => {
  process.env.CREDENTIALS_ENC_KEY = Buffer.alloc(32, 7).toString("base64");
  return { state: { client: null as unknown } };
});
vi.mock("@/lib/supabaseAdmin", () => ({
  getSupabaseAdmin: () => state.client,
  supabaseAdmin: new Proxy({}, { get: (_t, p) => Reflect.get(state.client as object, p) }),
}));
vi.mock("@/lib/email", async (original) => ({ ...(await original<object>()), sendEmail: async () => ({ ok: true }) }));

const PORT = 4023; // PostgREST; the /rest/v1 proxy is on PORT + 1
const uid = (n: number) => `aaaaaaaa-0000-4000-8000-00000000f00${n}`;
const [ADMIN, CUSTOMER_A, CUSTOMER_B, TESTER_A, TESTER_B] = [1, 2, 3, 4, 5].map(uid);
const PASSWORD = "Practice-only-4471";
const at = (days: number) => new Date(Date.now() + days * 86_400_000).toISOString();

const routes = (import.meta as unknown as { glob: (p: string) => Record<string, () => Promise<{ default: NextApiHandler }>> }).glob("../../src/pages/api/**/*.ts");
const token = (sub: string) => `h.${Buffer.from(JSON.stringify({ sub, aal: "aal2" })).toString("base64url")}.s`;
/** Calls a route as someone, and fails with the route's own words when the answer isn't the one expected. */
async function call(who: string, method: string, route: string, status: number, input: { query?: Record<string, string>; body?: unknown } = {}) {
  const { req, res } = createMocks({ method: method as "GET", query: input.query ?? {}, body: (input.body ?? {}) as Record<string, unknown>, headers: { authorization: `Bearer ${token(who)}` } });
  await (await routes[`../../src/pages/api/${route}.ts`]()).default(req as never, res as never);
  const text = String(res._getData());
  expect(res._getStatusCode(), `${method} ${route}: ${text}`).toBe(status);
  return JSON.parse(text);
}

describe.skipIf(!DB_TESTS_ENABLED || !POSTGREST_BIN)("two customers and two testers (real Postgres)", () => {
  let db: TestDb;
  let api: Postgrest;
  const sql = async (text: string, params: unknown[] = []) => (await db.pool.query(text, params)).rows;
  const sides: Record<"a" | "b", { customer: string; tester: string; email: string; host: string; id: string; assignment: string; finding: string }> = {
    a: { customer: CUSTOMER_A, tester: TESTER_A, email: "tester-a@example.test", host: "a.practice.test", id: "", assignment: "", finding: "" },
    b: { customer: CUSTOMER_B, tester: TESTER_B, email: "tester-b@example.test", host: "b.practice.test", id: "", assignment: "", finding: "" },
  };
  const { a, b } = sides;
  type Side = typeof a;
  const progress = (who: string, engagementId: string, status: number, body: object) => call(who, "POST", "admin/engagement-progress", status, { body: { engagementId, ...body } });
  const handling = (who: string, engagementId: string, status: number, body: object) => call(who, "POST", "admin/engagement-handling", status, { body: { engagementId, ...body } });
  const read = (who: string, engagementId: string, status: number) => call(who, "GET", "admin/engagement-progress", status, { query: { engagementId } });
  const assign = (s: Side, status: number, more: object = {}) => call(ADMIN, "POST", "admin/engagement-tester-access", status, { body: { engagementId: s.id, action: "assign", email: s.email, endsAt: at(3), agreed: true, ...more } });

  beforeAll(async () => {
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    db = await createTestDb();
    api = await startPostgrest(db, PORT);
    const client: SupabaseClient = api.client;
    client.auth.getUser = (async (jwt: string) => {
      const { sub } = JSON.parse(Buffer.from(jwt.split(".")[1], "base64url").toString()) as { sub: string };
      return { data: { user: { id: sub, email: `${sub}@example.test`, factors: [] } }, error: null };
    }) as never;
    Object.defineProperty(client, "storage", { value: fakeBucket().storage });
    state.client = client;
    await vi.waitFor(async () => {
      const { error } = await client.from("engagement_tester_access").select("id").limit(1);
      if (error) throw new Error(error.message);
    }, { timeout: 60_000, interval: 500 });

    for (const [id, email] of [[ADMIN, "admin@example.test"], [CUSTOMER_A, "customer-a@example.test"], [CUSTOMER_B, "customer-b@example.test"], [TESTER_A, a.email], [TESTER_B, b.email]]) await sql("insert into auth.users (id, email) values ($1, $2)", [id, email]);
    await sql("update public.users set is_admin = true where id = $1", [ADMIN]);
    for (const s of [a, b]) {
      [{ id: s.id }] = await sql("insert into engagements (owner, created_by, reference, customer_name, state, scan_profile, window_start, window_end, expires_at) values ($1, $2, $3, 'Practice Ltd', 'in_window', 'exposure', $4, $5, $6) returning id", [s.customer, ADMIN, `ENG-${s.host[0]}`, at(-1), at(2), at(5)]);
      await sql("insert into engagement_scope_hosts (engagement_id, owner, host, included, added_by) values ($1, $2, $3, true, $4)", [s.id, s.customer, s.host, ADMIN]);
    }
  });
  afterAll(async () => {
    api?.stop();
    await db?.drop();
  });

  it("nobody is let in until assigned, and only once they use two-step sign-in", async () => {
    await read(TESTER_A, a.id, 403);
    await assign(a, 409);
    for (const s of [a, b]) {
      await sql("insert into auth.mfa_factors (user_id, status) values ($1, 'verified')", [s.tester]);
      s.assignment = (await assign(s, 201)).id;
    }
    // Again for the same person changes it, and doesn't add a second.
    expect((await assign(a, 200)).id).toBe(a.assignment);
    expect(await sql("select count(*)::int as n from engagement_tester_access")).toEqual([{ n: 2 }]);
  });

  it("each does their own work", async () => {
    for (const s of [a, b]) {
      expect((await call(s.tester, "GET", "testing/index", 200)).engagements.map((e: { id: string }) => e.id)).toEqual([s.id]);
      expect((await call(s.tester, "GET", "testing/[id]", 200, { query: { id: s.id } })).scope).toEqual([{ host: s.host, included: true, takenOutAt: null }]);
      s.finding = (await progress(s.tester, s.id, 201, { action: "add_finding", finding: { host: s.host, title: "Weak lock-out", severity: "medium", evidence: "Ten tries allowed" } })).id;
      await progress(s.tester, s.id, 201, { action: "add_activity", entry: { host: s.host, description: "Tried ten passwords", startedAt: at(-0.1) } });
      await call(s.tester, "POST", "admin/engagement-screenshots", 201, { body: { engagementId: s.id, action: "add", findingId: s.finding, caption: "Ten tries", covered: true, dataUrl: jpegDataUrl() } });
      expect((await read(s.tester, s.id, 200)).activity).toMatchObject([{ description: "Tried ten passwords", mine: true }]);
    }
  });

  it("neither reaches the other's, whichever id they send", async () => {
    for (const [me, other] of [[a, b], [b, a]]) {
      const before = await sql("select * from engagement_findings where id = $1", [other.finding]);
      await read(me.tester, other.id, 403);
      await call(me.tester, "GET", "testing/[id]", 404, { query: { id: other.id } });
      await call(me.tester, "POST", "engagements/[id]/abort", 404, { query: { id: other.id } });
      await progress(me.tester, other.id, 403, { action: "edit_finding", findingId: other.finding, changes: { title: "Changed" } });
      await progress(me.tester, me.id, 409, { action: "edit_finding", findingId: other.finding, changes: { title: "Changed" } });
      await handling(me.tester, other.id, 403, { action: "add", host: other.host, label: "L", secret: PASSWORD });
      expect(await sql("select * from engagement_findings where id = $1", [other.finding])).toEqual(before);
    }
  });

  it("only an admin confirms, and only the version on their screen", async () => {
    await progress(TESTER_A, a.id, 403, { action: "edit_finding", findingId: a.finding, status: "confirmed" });
    const seen = (await read(ADMIN, a.id, 200)).findings[0].updated_at;
    await progress(TESTER_A, a.id, 200, { action: "edit_finding", findingId: a.finding, changes: { title: "Changed since" } });
    await progress(ADMIN, a.id, 409, { action: "edit_finding", findingId: a.finding, status: "confirmed", seen });
    const now = (await read(ADMIN, a.id, 200)).findings[0].updated_at;
    await progress(ADMIN, a.id, 200, { action: "edit_finding", findingId: a.finding, status: "confirmed", seen: now });
    await progress(TESTER_A, a.id, 409, { action: "edit_finding", findingId: a.finding, changes: { title: "After" } });
  });

  it("the customer's password stays shut until an admin allows it", async () => {
    const { id: secretId } = await call(CUSTOMER_A, "POST", "engagements/[id]/handling", 201, { query: { id: a.id }, body: { action: "add", host: a.host, label: "Test login", secret: PASSWORD } });
    await handling(TESTER_A, a.id, 403, { action: "open", secretId });
    await assign(a, 200, { mayOpenSecrets: true });
    expect((await handling(TESTER_A, a.id, 200, { action: "open", secretId })).secret).toBe(PASSWORD);
    await handling(TESTER_B, b.id, 403, { action: "open", secretId });
    expect(await sql("select actor from audit_logs where action = 'engagement_secret.opened'")).toEqual([{ actor: TESTER_A }]);
  });

  it("the customer's activity log never names the tester", async () => {
    const { loadActivity } = await import("@/lib/activityLog");
    const loaded = await loadActivity(state.client as SupabaseClient, CUSTOMER_A, { window: { from: at(-1), to: at(1) }, limit: 100 });
    const text = JSON.stringify(loaded);
    expect(text).toContain("Testing team");
    expect(text).not.toContain(a.email);
    expect(text).not.toContain(TESTER_A);
  });

  it("stopping the test ends it for its tester, and taking one off ends it for the other", async () => {
    await call(TESTER_A, "POST", "engagements/[id]/abort", 200, { query: { id: a.id }, body: { reason: "The site went down" } });
    await read(TESTER_A, a.id, 403);
    await read(TESTER_B, b.id, 200);
    await call(ADMIN, "POST", "admin/engagement-tester-access", 200, { body: { engagementId: b.id, action: "remove", testerId: b.assignment } });
    await read(TESTER_B, b.id, 403);
    expect((await call(TESTER_B, "GET", "testing/index", 200)).engagements).toEqual([]);
  });
});
