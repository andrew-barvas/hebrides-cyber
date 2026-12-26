// @vitest-environment node
// Agreeing when each penetration-test finding will be fixed: both sides against
// an in-memory database.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";

const h = vi.hoisted(() => ({ auth: vi.fn(), requireAdmin: vi.fn(), email: vi.fn(), db: { current: null as unknown } }));
const client = vi.hoisted(() => new Proxy({}, { get: (_t, k) => (h.db.current as Record<PropertyKey, unknown>)[k] }));
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: h.auth, supabaseAdmin: client }));
vi.mock("@/lib/adminAuth", () => ({ requireAdmin: h.requireAdmin, supabaseAdmin: client }));
vi.mock("@/lib/email", async (original) => ({ ...(await original<typeof import("@/lib/email")>()), sendEmail: h.email }));

import handler from "@/pages/api/engagements/[id]/fix-dates";
import { deleteEvidence } from "@/lib/engagementHandling";

const EID = "e1000000-0000-4000-8000-000000000001";
const F1 = "f1000000-0000-4000-8000-000000000001";
const F2 = "f1000000-0000-4000-8000-000000000002";
const DRAFT = "f1000000-0000-4000-8000-000000000003";
const OWNER = "0a000000-0000-4000-8000-000000000001";
const ADMIN = "a1000000-0000-4000-8000-000000000001";
const STRANGER = "0b000000-0000-4000-8000-000000000001";
const day = (n: number) => new Date(Date.now() + n * 86_400_000).toISOString().slice(0, 10);
const finding = (id: string, check_id: string, status = "confirmed") => ({ id, engagement_id: EID, owner: OWNER, host: "a.example", check_id, severity: "high", title: `Finding ${check_id}`, remediation: "", business_impact: "", status, evidence: "", withdrawn_reason: null });

let db: MemoryDb;
beforeEach(() => {
  vi.stubEnv("CONTACT_EMAIL", "team@example.test");
  vi.spyOn(console, "error").mockImplementation(() => undefined);
  h.email.mockReset().mockResolvedValue({ ok: true });
  db = memoryDb({
    users: [{ id: OWNER, email: "owner@example.test" }],
    engagements: [{ id: EID, owner: OWNER, reference: "ENG-1", state: "reported", expires_at: "2099-01-01T00:00:00Z", evidence_retention_days: 365 }],
    engagement_findings: [finding(F1, "one"), finding(F2, "two"), finding(DRAFT, "three", "draft")],
    engagement_reports: [], engagement_report_items: [], engagement_finding_work: [], engagement_fix_dates: [], audit_logs: [], finding_lifecycle: [], finding_triage: [],
  });
  h.db.current = db.client;
});

async function call(who: string, method: "GET" | "POST", body?: object, via = "session") {
  h.auth.mockResolvedValue(who ? { ownerId: who, via } : null);
  h.requireAdmin.mockResolvedValue(who === ADMIN ? ADMIN : null);
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query: { id: EID }, body: body as Record<string, unknown> });
  await handler(req, res);
  return { status: res._getStatusCode(), json: JSON.parse(res._getData() || "{}"), raw: String(res._getData()) };
}
const propose = (who: string, dueOn: string, over: object = {}) => call(who, "POST", { action: "propose", findingIds: [F1], dueOn, ...over });
const first = async (who = OWNER) => (await call(who, "GET")).json.findings.find((f: { id: string }) => f.id === F1);
let clock = 0;
const PID = "d1000000-0000-4000-8000-000000000001";
/** The newest proposal, given a real id so it can be named in a request. */
const newest = (id = PID) => {
  Object.assign(db.rows("engagement_fix_dates").at(-1)!, { id, created_at: new Date(Date.now() - 60_000 + clock++ * 1000).toISOString() });
  return id;
};
const agree = (who: string, id: string) => call(who, "POST", { action: "agree", proposalIds: [id] });

describe("agreeing a fix date", () => {
  it("one side proposes, the other agrees, and the work list gets the date", async () => {
    expect((await propose(OWNER, day(30))).status).toBe(201);
    expect(await first(ADMIN)).toMatchObject({ agreed: null, open: { dueOn: day(30), fromTeam: false } });
    const id = newest();
    expect((await agree(OWNER, id)).status).toBe(409); // nobody agrees with themselves
    expect((await agree(ADMIN, id)).status).toBe(200);
    expect(await first()).toMatchObject({ agreed: { dueOn: day(30), late: false }, open: null, history: [{ dueOn: day(30), fromTeam: false }] });
    expect(db.rows("engagement_finding_work")).toMatchObject([{ host: "a.example", check_id: "one", due_on: day(30) }]);
    expect(db.rows("audit_logs").map((a) => a.action)).toEqual(expect.arrayContaining(["engagement_fix_date.proposed", "engagement_fix_date.agreed"]));
    expect((await agree(ADMIN, id)).status).toBe(409); // once only
  });

  it("moving an agreed date needs a reason, stands until agreed, and keeps the old one", async () => {
    await propose(ADMIN, day(10));
    await agree(OWNER, newest());
    expect(await propose(OWNER, day(40))).toMatchObject({ status: 409, json: { error: "Say why the agreed date is moving." } });
    expect((await propose(OWNER, day(40), { note: "Waiting for a supplier" })).status).toBe(201);
    expect(await first()).toMatchObject({ agreed: { dueOn: day(10) }, open: { dueOn: day(40), note: "Waiting for a supplier" } });
    await agree(ADMIN, newest("d1000000-0000-4000-8000-000000000002"));
    const f = await first();
    expect(f.agreed.dueOn).toBe(day(40));
    expect(f.history.map((x: { dueOn: string }) => x.dueOn)).toEqual([day(40), day(10)]);
  });

  it("an offer that has been replaced can't be agreed to", async () => {
    await propose(OWNER, day(30));
    const old = newest();
    db.rows("engagement_fix_dates")[0].created_at = "2026-01-01T00:00:00Z";
    await propose(ADMIN, day(7));
    expect((await agree(ADMIN, old)).status).toBe(409);
    expect(await first()).toMatchObject({ open: { dueOn: day(7), fromTeam: true } });
  });

  it("says when the date has passed, and when the team is working to another one", async () => {
    await propose(OWNER, day(30));
    await agree(ADMIN, newest());
    db.rows("engagement_fix_dates")[0].due_on = day(-2);
    expect(await first()).toMatchObject({ agreed: { late: true }, workDue: day(30) });
  });

  it("covers several findings with one email, which names nothing", async () => {
    expect((await propose(OWNER, day(30), { findingIds: [F1, F2] })).status).toBe(201);
    expect(db.rows("engagement_fix_dates")).toHaveLength(2);
    // Another while one is still waiting isn't another email.
    await propose(OWNER, day(31));
    expect(h.email).toHaveBeenCalledTimes(1);
    expect(JSON.stringify(h.email.mock.calls)).not.toMatch(/a\.example|Finding one/);
  });
});

describe("what is refused", () => {
  it("agreeing to a date that has gone by", async () => {
    await propose(ADMIN, day(5));
    const id = newest();
    db.rows("engagement_fix_dates")[0].due_on = day(-1);
    expect(await agree(OWNER, id)).toMatchObject({ status: 409, json: { error: expect.stringMatching(/passed/) } });
    expect(db.rows("engagement_finding_work")).toEqual([]);
  });

  it("agreeing to an offer that was replaced a moment earlier", async () => {
    await propose(ADMIN, day(5));
    const id = newest();
    const real = db.client;
    h.db.current = new Proxy(real, {
      get: (t, k) => k !== "from" ? Reflect.get(t, k) : (table: string) => {
        const q = t.from(table) as unknown as Record<string, unknown>;
        if (table !== "engagement_fix_dates" || db.rows(table).length > 1) return q;
        const update = q.update as (v: object) => unknown;
        q.update = (v: object) => {
          db.rows(table).push({ ...db.rows(table)[0], id: "d1000000-0000-4000-8000-000000000009", due_on: day(9), created_at: new Date().toISOString(), agreed_at: null });
          return update.call(q, v);
        };
        return q;
      },
    });
    expect((await agree(OWNER, id)).status).toBe(409);
    expect(await first()).toMatchObject({ agreed: null, open: { dueOn: day(9) } });
    expect(db.rows("engagement_finding_work")).toEqual([]);
  });

  it("new dates once the evidence date has come: the reason would be deleted that night", async () => {
    Object.assign(db.rows("engagements")[0], { state: "closed", closed_at: "2024-01-01T00:00:00Z", expires_at: "2024-01-02T00:00:00Z" });
    expect((await propose(OWNER, day(5), { note: "Why" })).status).toBe(409);
    expect(db.rows("engagement_fix_dates")).toEqual([]);
  });

  it("drafts, past dates, far-off dates, secrets and findings from elsewhere", async () => {
    for (const over of [{ findingIds: [DRAFT] }, { findingIds: [STRANGER] }]) expect((await propose(OWNER, day(5), over)).status).toBe(409);
    for (const d of [day(-1), day(900), "2026-02-31", "soon"]) expect((await propose(OWNER, d)).status, d).toBe(400);
    expect((await call(OWNER, "GET")).raw).not.toContain("Finding three");
    expect(db.rows("engagement_fix_dates")).toEqual([]);
  });

  it("one already shown to be fixed", async () => {
    db.rows("engagement_reports").push({ id: "r1", engagement_id: EID, status: "published" });
    db.rows("engagement_report_items").push({ ...finding(F1, "one"), report_id: "r1", included: true, outcome: "confirmed", retest_status: "fixed", retested_at: "2026-12-01T00:00:00Z" });
    expect((await propose(OWNER, day(5))).status).toBe(409);
    expect(await first()).toMatchObject({ fixed: true });
    // Unless a scan has seen it again since. A date agreed the last time doesn't carry over.
    db.rows("engagement_fix_dates").push({ id: PID, engagement_id: EID, owner: OWNER, host: "a.example", check_id: "one", due_on: "2026-11-30", note: "", from_team: true, created_at: "2026-11-01T00:00:00Z", agreed_at: "2026-11-02T00:00:00Z" });
    db.rows("finding_lifecycle").push({ id: "l", owner: OWNER, target_host: "a.example", check_id: "one", first_seen_at: "2026-12-10T00:00:00Z", last_seen_at: "2026-12-11T00:00:00Z", resolved_at: null });
    expect(await first()).toMatchObject({ fixed: false, agreed: null, open: null });
  });

  it("strangers, API keys and the signed out", async () => {
    await propose(ADMIN, day(5));
    const id = newest();
    expect((await call(STRANGER, "GET")).status).toBe(404);
    expect((await agree(STRANGER, id)).status).toBe(404);
    expect((await call(OWNER, "GET", undefined, "api_key")).status).toBe(403);
    expect((await call("", "GET")).status).toBe(401);
    expect(db.rows("engagement_fix_dates")[0].agreed_at ?? null).toBeNull();
  });

  it("a failed read is an error, not an empty list", async () => {
    db.fail({ table: "engagement_fix_dates", op: "*", message: "secret detail" });
    const r = await call(OWNER, "GET");
    expect(r.status).toBe(500);
    expect(r.raw).not.toContain("secret detail");
  });
});

it("the evidence still goes before this table exists", async () => {
  db.rows("engagement_findings")[0].evidence = "screen";
  db.fail({ table: "engagement_fix_dates", op: "*", message: "no table", code: "42P01" });
  expect(await deleteEvidence(db.client, EID)).toMatchObject({ ok: true });
  expect(db.rows("engagement_findings")[0].evidence).toBe("");
});

it("reasons go with the evidence, dates stay", async () => {
  await propose(OWNER, day(5), { note: "Private reason" });
  expect((await deleteEvidence(db.client, EID)).ok).toBe(true);
  expect(db.rows("engagement_fix_dates")).toMatchObject([{ note: "", due_on: day(5) }]);
});
