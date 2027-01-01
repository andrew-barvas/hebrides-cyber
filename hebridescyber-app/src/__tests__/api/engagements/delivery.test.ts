// @vitest-environment node
// Getting ready, accepting a risk, questions on a finding, who tests, and how
// fixing is going: the customer and admin routes against an in-memory database.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiHandler, NextApiRequest, NextApiResponse } from "next";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";

const h = vi.hoisted(() => ({ auth: vi.fn(), requireAdmin: vi.fn(), email: vi.fn(), db: { current: null as unknown } }));
const client = vi.hoisted(() => new Proxy({}, { get: (_t, k) => (h.db.current as Record<PropertyKey, unknown>)[k] }));
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: h.auth, supabaseAdmin: client }));
vi.mock("@/lib/adminAuth", () => ({ requireAdmin: h.requireAdmin, supabaseAdmin: client }));
vi.mock("@/lib/email", async (original) => ({ ...(await original<typeof import("@/lib/email")>()), sendEmail: h.email }));

import readiness from "@/pages/api/engagements/[id]/readiness";
import risks from "@/pages/api/engagements/[id]/risks";
import messages from "@/pages/api/engagements/[id]/messages";
import testersOnTest from "@/pages/api/engagements/[id]/testers";
import fixProgress from "@/pages/api/engagements/fix-progress";
import adminTesters from "@/pages/api/admin/testers";
import launch from "@/pages/api/admin/exploit-readiness";
import { encryptSecret } from "@/lib/credentialEncryption";
import { deleteEvidence } from "@/lib/engagementHandling";
import { READINESS_ITEMS } from "@/lib/engagementReadiness";
import { loadFixDates } from "@/lib/engagementFixDates";
import { loadWorkList } from "@/lib/workList";

const EID = "e1000000-0000-4000-8000-000000000001";
const OTHER = "e1000000-0000-4000-8000-000000000002";
const F1 = "f1000000-0000-4000-8000-000000000001";
const F2 = "f1000000-0000-4000-8000-000000000002";
const DRAFT = "f1000000-0000-4000-8000-000000000003";
const OWNER = "0a000000-0000-4000-8000-000000000001";
const ADMIN = "a1000000-0000-4000-8000-000000000001";
const STRANGER = "0b000000-0000-4000-8000-000000000001";
const T1 = "71000000-0000-4000-8000-000000000001";
const T2 = "71000000-0000-4000-8000-000000000002";
const DEC = "d1000000-0000-4000-8000-000000000001";
const day = (n: number) => new Date(Date.now() + n * 86_400_000).toISOString().slice(0, 10);
const at = (n: number) => new Date(Date.now() + n * 86_400_000).toISOString();
const finding = (id: string, check_id: string, over: object = {}) => ({ id, engagement_id: EID, owner: OWNER, host: "a.example", check_id, severity: "high", title: `Finding ${check_id}`, remediation: "Patch it", business_impact: "", status: "confirmed", evidence: "", withdrawn_reason: null, confirmed_at: at(-20), created_at: at(-20), ...over });

let db: MemoryDb;
beforeEach(() => {
  vi.unstubAllEnvs();
  vi.stubEnv("CONTACT_EMAIL", "team@example.test");
  vi.spyOn(console, "error").mockImplementation(() => undefined);
  h.email.mockReset().mockResolvedValue({ ok: true });
  db = memoryDb({
    users: [{ id: OWNER, email: "owner@example.test", is_admin: false }, { id: ADMIN, email: "a@example.test", is_admin: true }],
    engagements: [{ id: EID, owner: OWNER, reference: "ENG-1", state: "in_window", window_start: at(-5), window_end: at(5), expires_at: "2099-01-01T00:00:00Z", evidence_retention_days: 365, chat_alerts: false, coverage_lists: null, created_at: at(-30) }],
    engagement_findings: [finding(F1, "one"), finding(F2, "two", { severity: "low" }), finding(DRAFT, "secret-draft", { status: "draft" })],
    engagement_reports: [], engagement_report_items: [], engagement_finding_work: [], engagement_fix_dates: [], engagement_messages: [], engagement_alerts: [], engagement_retests: [], engagement_retest_items: [], engagement_report_versions: [], engagement_activity: [], engagement_screenshots: [],
    engagement_readiness: [], engagement_risk_decisions: [], engagement_secrets: [], tool_kill_switches: [], testers: [], tester_qualifications: [], engagement_testers: [],
    audit_logs: [], finding_lifecycle: [], finding_triage: [], monitored_targets: [], ticket_links: [], organisations: [], organisation_members: [],
  });
  h.db.current = db.client;
});

async function call(handler: NextApiHandler, who: string, method: "GET" | "POST" | "PUT", body?: object, query: Record<string, string> = { id: EID }, via = "session") {
  h.auth.mockResolvedValue(who ? { ownerId: who, via } : null);
  h.requireAdmin.mockResolvedValue(who === ADMIN ? ADMIN : null);
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query, body: body as Record<string, unknown> });
  await handler(req, res);
  const raw = String(res._getData());
  return { status: res._getStatusCode(), raw, json: raw.startsWith("{") ? JSON.parse(raw) : {} };
}
const actions = () => db.rows("audit_logs").map((a) => a.action);
const missing = (table: string) => db.fail({ table, op: "select", message: "missing", code: "42P01" });

describe("every customer route", () => {
  const all: Array<[string, NextApiHandler]> = [["readiness", readiness], ["risks", risks], ["testers", testersOnTest]];
  it.each(all)("%s is a 404 to another account, and refuses an API key and nobody", async (_n, route) => {
    expect((await call(route, STRANGER, "GET")).status).toBe(404);
    expect((await call(route, OWNER, "GET", undefined, { id: EID }, "key")).status).toBe(403);
    expect((await call(route, "", "GET")).status).toBe(401);
    expect((await call(route, OWNER, "PUT")).status).toBe(405);
  });
  it.each([["engagement_readiness", readiness], ["engagement_risk_decisions", risks], ["engagement_testers", testersOnTest]] as Array<[string, NextApiHandler]>)("%s: says it isn't available before the migration, and hides a database error", async (table, route) => {
    missing(table);
    expect((await call(route, OWNER, "GET")).status).toBe(503);
  });
  it.each([["engagement_readiness", readiness], ["engagement_risk_decisions", risks], ["engagement_testers", testersOnTest]] as Array<[string, NextApiHandler]>)("%s: hides a database error", async (table, route) => {
    db.fail({ table, op: "select", message: "relation secret_name broke" });
    const r = await call(route, OWNER, "GET");
    expect(r.status).toBe(500);
    expect(r.raw).not.toMatch(/secret_name/);
  });
});

describe("getting ready", () => {
  const answer = (item: string, status: string, note = "", who = OWNER) => call(readiness, who, "POST", { item, status, note });

  it("lists everything to do, and keeps an answer until it is taken back", async () => {
    expect((await call(readiness, OWNER, "GET")).json).toMatchObject({ canAnswer: true, items: READINESS_ITEMS.map((i) => ({ id: i.id, status: "todo" })) });
    expect((await answer("backups", "ready")).status).toBe(200);
    expect((await call(readiness, ADMIN, "GET")).json).toMatchObject({ canAnswer: false });
    expect(db.rows("engagement_readiness")).toMatchObject([{ item: "backups", status: "ready", owner: OWNER, answered_by: OWNER }]);
    await answer("backups", "todo");
    expect(db.rows("engagement_readiness")).toHaveLength(0);
    expect(actions()).toEqual(expect.arrayContaining(["engagement_readiness.answered"]));
  });

  it("needs a reason for something that doesn't apply, a real item, and no password", async () => {
    expect((await answer("backups", "not_needed")).status).toBe(400);
    expect((await answer("backups", "not_needed", "It's a static site")).status).toBe(200);
    expect((await answer("launch-missiles", "ready")).status).toBe(400);
    expect((await answer("accounts", "ready", "password: Hunter2!Hunter2")).status).toBe(400);
  });

  it("is the customer's to answer, and only until testing has finished", async () => {
    expect((await answer("backups", "ready", "", ADMIN)).status).toBe(403);
    db.rows("engagements")[0].state = "reported";
    expect((await answer("backups", "ready")).status).toBe(409);
  });

  it("tells our team once, when the last one is answered", async () => {
    for (const i of READINESS_ITEMS) await answer(i.id, "ready");
    await answer("backups", "ready", "Checked again");
    expect(h.email).toHaveBeenCalledTimes(1);
    expect(h.email.mock.calls[0][0].to).toBe("team@example.test");
  });
});

describe("accepting a risk", () => {
  const accept = (over: object = {}, who = OWNER) => call(risks, who, "POST", { action: "accept", findingId: F1, reason: "The system is being replaced in March", name: "Ann Owner", role: "Director", reviewOn: day(60), agree: true, ...over });
  const mine = async (who = OWNER) => (await call(risks, who, "GET")).json.findings.find((f: { id: string }) => f.id === F1);

  it("records who, why and until when, and takes it off the work list until then", async () => {
    expect((await loadWorkList(db.client, OWNER)).items.map((i) => i.id)).toContain(F1);
    expect((await accept()).status).toBe(201);
    expect(await mine(ADMIN)).toMatchObject({ accepted: { reason: "The system is being replaced in March", name: "Ann Owner", role: "Director", reviewOn: day(60) }, reviewDue: false });
    expect((await loadWorkList(db.client, OWNER)).items.map((i) => i.id)).not.toContain(F1);
    expect(h.email).toHaveBeenCalledTimes(1);
    expect(JSON.stringify(h.email.mock.calls)).not.toMatch(/Finding one|a\.example|replaced/);
    expect(actions()).toContain("engagement_risk.accepted");
    expect(JSON.stringify(db.rows("audit_logs"))).not.toMatch(/replaced in March/);
    expect((await accept()).status).toBe(409);
  });

  it("comes back after its review date, and can then be decided again", async () => {
    await accept();
    db.rows("engagement_risk_decisions")[0].review_on = day(-1);
    expect(await mine()).toMatchObject({ accepted: null, reviewDue: true });
    expect((await loadWorkList(db.client, OWNER)).items.map((i) => i.id)).toContain(F1);
    expect((await accept()).status).toBe(201);
    expect(db.rows("engagement_risk_decisions").filter((r) => !r.ended_at)).toHaveLength(1);
    expect((await mine()).history).toHaveLength(2);
  });

  it("can be taken back by the customer, once", async () => {
    await accept();
    Object.assign(db.rows("engagement_risk_decisions")[0], { id: DEC });
    expect((await call(risks, ADMIN, "POST", { action: "end", decisionId: DEC })).status).toBe(403);
    expect((await call(risks, OWNER, "POST", { action: "end", decisionId: DEC })).status).toBe(200);
    expect((await call(risks, OWNER, "POST", { action: "end", decisionId: DEC })).status).toBe(409);
    expect(await mine()).toMatchObject({ accepted: null, reviewDue: false });
    expect(actions()).toContain("engagement_risk.ended");
  });

  it("is only the customer's, needs its facts, and stays inside a year", async () => {
    expect((await accept({}, ADMIN)).status).toBe(403);
    for (const bad of [{ reason: "no" }, { name: "" }, { role: "" }, { agree: false }, { reviewOn: day(400) }, { reviewOn: day(-1) }, { reason: "The password: Hunter2!Hunter2 is known" }]) expect((await accept(bad)).status).toBe(400);
    expect((await accept({ findingId: DRAFT })).status).toBe(409);
    expect(db.rows("engagement_risk_decisions")).toHaveLength(0);
  });

  it("stops a missed date being called late", async () => {
    db.rows("engagement_fix_dates").push({ id: "x", engagement_id: EID, owner: OWNER, host: "a.example", check_id: "one", due_on: day(-3), note: "", from_team: true, created_at: at(-10), agreed_at: at(-9) });
    const late = async () => ((await loadFixDates(db.client, { id: EID, owner: OWNER })) as unknown as { data: Array<{ id: string; agreed: { late: boolean } | null }> }).data.find((f) => f.id === F1)!.agreed!.late;
    expect(await late()).toBe(true);
    await accept();
    expect(await late()).toBe(false);
  });

  it("loses its words, not the decision, when the evidence is deleted", async () => {
    await accept();
    await call(readiness, OWNER, "POST", { item: "backups", status: "not_needed", note: "It's a static site" });
    expect((await deleteEvidence(db.client, EID)).ok).toBe(true);
    expect(db.rows("engagement_risk_decisions")).toMatchObject([{ reason: "", accepted_by_name: "Ann Owner", review_on: day(60) }]);
    expect(db.rows("engagement_readiness")).toMatchObject([{ status: "not_needed", note: "" }]);
  });

  it("refuses once the evidence date has come", async () => {
    Object.assign(db.rows("engagements")[0], { state: "closed", closed_at: at(-400) });
    expect((await accept()).status).toBe(409);
  });
});

describe("a question on a finding", () => {
  const send = (who: string, over: object = {}) => call(messages, who, "POST", { action: "send", body: "Is this the live shop?", ...over });
  it("says which finding it is about, to both sides", async () => {
    expect((await send(OWNER, { findingId: F1 })).status).toBe(201);
    const r = await call(messages, ADMIN, "GET");
    expect(r.json.messages).toMatchObject([{ body: "Is this the live shop?", finding_id: F1 }]);
    expect(r.json.findings.map((f: { id: string }) => f.id).sort()).toEqual([F1, F2]);
  });
  it("never names a draft, whoever asks, and can't point at one", async () => {
    for (const who of [OWNER, ADMIN]) {
      expect((await call(messages, who, "GET")).raw).not.toMatch(/secret-draft/);
      expect((await send(who, { findingId: DRAFT })).status).toBe(400);
    }
    expect((await send(OWNER, { findingId: OTHER })).status).toBe(400);
  });
  it("still sends an ordinary message before the migration", async () => {
    expect((await send(OWNER)).status).toBe(201);
    expect(db.rows("engagement_messages")[0]).not.toHaveProperty("about_host");
  });
});

describe("who tests", () => {
  const admin = (body: object) => call(adminTesters, ADMIN, "POST", body);
  beforeEach(() => {
    db.rows("testers").push({ id: T1, name: "Test Person", role: "Tester", active: true, created_at: at(-9) }, { id: T2, name: "Left Us", role: "Tester", active: false, created_at: at(-8) });
    db.rows("tester_qualifications").push(
      { id: "q1", tester_id: T1, title: "Checked one", awarded_by: "Board", reference: "REF-123", expires_on: day(30), checked_on: day(-3), created_at: at(-3) },
      { id: "q2", tester_id: T1, title: "Unchecked one", awarded_by: "Board", reference: "", expires_on: null, checked_on: null, created_at: at(-2) },
      { id: "q3", tester_id: T1, title: "Run out", awarded_by: "Board", reference: "", expires_on: day(-1), checked_on: day(-300), created_at: at(-1) },
    );
  });

  it("is for admins only", async () => {
    expect((await call(adminTesters, OWNER, "GET")).status).toBe(403);
    expect((await call(adminTesters, ADMIN, "PUT")).status).toBe(405);
  });

  it("shows the customer only qualifications that are checked and in date, without their numbers", async () => {
    expect((await admin({ action: "assign", engagementId: EID, testerId: T1 })).status).toBe(201);
    const r = await call(testersOnTest, OWNER, "GET");
    expect(r.json.testers).toEqual([{ name: "Test Person", role: "Tester", qualifications: [{ title: "Checked one", awardedBy: "Board", expiresOn: day(30), checkedOn: day(-3) }] }]);
    expect(r.raw).not.toMatch(/REF-123|Unchecked|Run out/);
    expect((await admin({ action: "assign", engagementId: EID, testerId: T1 })).status).toBe(409);
    expect((await admin({ action: "unassign", engagementId: EID, testerId: T1 })).status).toBe(200);
    expect((await call(testersOnTest, OWNER, "GET")).json.testers).toEqual([]);
    expect((await admin({ action: "unassign", engagementId: EID, testerId: T1 })).status).toBe(404);
    expect(actions()).toEqual(expect.arrayContaining(["engagement_tester.assigned", "engagement_tester.removed"]));
  });

  it("warns when someone is booked twice, and says when it can't tell", async () => {
    db.rows("engagements").push({ id: OTHER, owner: STRANGER, reference: "ENG-2", state: "authorised", window_start: at(4), window_end: at(9), created_at: at(-1) });
    await admin({ action: "assign", engagementId: EID, testerId: T1 });
    expect((await admin({ action: "assign", engagementId: OTHER, testerId: T1 })).json.clashes).toEqual([{ reference: "ENG-1", why: "overlaps" }]);
    db.rows("engagements")[1].window_start = null;
    expect((await call(adminTesters, ADMIN, "GET", undefined, { engagement: EID })).json.assigned).toMatchObject([{ testerId: T1, clashes: [{ reference: "ENG-2", why: "no_dates" }] }]);
    db.rows("engagements")[1].state = "closed";
    expect((await call(adminTesters, ADMIN, "GET", undefined, { engagement: EID })).json.assigned).toMatchObject([{ clashes: [] }]);
  });

  it("won't assign someone who has left, or to an engagement that isn't there or has ended", async () => {
    expect((await admin({ action: "assign", engagementId: EID, testerId: T2 })).status).toBe(409);
    expect((await admin({ action: "assign", engagementId: OTHER, testerId: T1 })).status).toBe(404);
    db.rows("engagements")[0].state = "closed";
    expect((await admin({ action: "assign", engagementId: EID, testerId: T1 })).status).toBe(409);
  });

  it("adds people and qualifications, and refuses a check dated in the future", async () => {
    expect((await admin({ action: "add", name: "New Person", role: "Lead" })).status).toBe(201);
    const q = { action: "add_qualification", testerId: T1, title: "Another", awardedBy: "Board" };
    expect((await admin({ ...q, checkedOn: day(2) })).status).toBe(400);
    expect((await admin({ ...q, checkedOn: day(0), expiresOn: day(9) })).status).toBe(201);
    expect((await admin({ ...q, testerId: OTHER })).status).toBe(404);
    expect((await admin({ action: "set_active", testerId: T1, active: false })).status).toBe(200);
    expect((await admin({ action: "set_active", testerId: OTHER, active: false })).status).toBe(404);
    db.rows("tester_qualifications")[0].id = DEC;
    expect((await admin({ action: "remove_qualification", id: DEC })).status).toBe(200);
    expect((await admin({ action: "remove_qualification", id: DEC })).status).toBe(404);
    expect((await call(adminTesters, ADMIN, "GET")).json.testers).toHaveLength(3);
  });

  it("says when its tables aren't there yet", async () => {
    missing("testers");
    expect((await call(adminTesters, ADMIN, "GET")).status).toBe(503);
  });
});

describe("how fixing is going", () => {
  const get = (who = OWNER, query: Record<string, string> = {}, via = "session") => call(fixProgress, who, "GET", undefined, query, via);
  it("counts open, fixed and accepted, and times only what a retest proved", async () => {
    db.rows("engagements").push({ id: OTHER, owner: OWNER, reference: "ENG-0", state: "closed", created_at: at(-90) });
    db.rows("engagement_reports").push({ id: "r0", engagement_id: OTHER, status: "acknowledged" });
    db.rows("engagement_findings").push(finding("old", "three", { engagement_id: OTHER, confirmed_at: at(-60) }));
    db.rows("engagement_report_items").push({ id: "i0", report_id: "r0", host: "a.example", check_id: "three", severity: "critical", title: "=cmd()", remediation: "", business_impact: "", included: true, outcome: "confirmed", retest_status: "fixed", retested_at: at(-50) });
    await call(risks, OWNER, "POST", { action: "accept", findingId: F2, reason: "Small and going away soon", name: "Ann", role: "Owner", reviewOn: day(9), agree: true });
    db.rows("engagement_finding_work").push({ id: "w", engagement_id: EID, owner: OWNER, host: "a.example", check_id: "one", status: "open", status_at: at(-5), due_on: day(-1), updated_at: at(-5) });
    expect((await get()).json).toMatchObject({ tests: 2, total: 3, open: 1, fixed: 1, accepted: 1, overdue: 1, medianDaysToFix: 10, timedFrom: 1, bySeverity: { critical: { open: 0, fixed: 1, accepted: 0 }, high: { open: 1 }, low: { accepted: 1 } } });
    const csv = await get(OWNER, { format: "csv" });
    expect(csv.raw).toContain("'=cmd()");
    expect(csv.raw).toContain("Risk accepted");
    expect(csv.raw).not.toMatch(/secret-draft/);
    expect((await get(STRANGER)).json).toMatchObject({ total: 0, medianDaysToFix: null });
    expect(actions()).toContain("engagement_finding.exported");
  });
  it("needs a session, and says when it can't be read", async () => {
    expect((await get("")).status).toBe(401);
    expect((await get(OWNER, {}, "key")).status).toBe(403);
    expect((await call(fixProgress, OWNER, "POST")).status).toBe(405);
    db.fail({ table: "engagement_findings", op: "select", message: "down" });
    expect((await get()).status).toBe(500);
  });
});

describe("the launch check", () => {
  it("is for admins, reads the real settings, and leaves the owner's part to the owner", async () => {
    expect((await call(launch, OWNER, "GET")).status).toBe(403);
    expect((await call(launch, ADMIN, "POST")).status).toBe(405);
    const r = await call(launch, ADMIN, "GET");
    expect(r.status).toBe(200);
    const by = Object.fromEntries(r.json.checks.map((c: { id: string; status: string }) => [c.id, c.status]));
    expect(by).toMatchObject({ second_admin: "todo", tester: "todo", active_testing: "info" });
    expect(r.json.ownerItems).toContain("OT-51");
    expect(r.raw).not.toMatch(/ready to launch/i);
  });
  it("says it couldn't check, never that nothing is there", async () => {
    db.fail({ table: "users", op: "select", message: "down" });
    const r = await call(launch, ADMIN, "GET");
    expect(r.json.checks.find((c: { id: string }) => c.id === "second_admin").status).toBe("unknown");
  });

  const KEY = "ab".repeat(32);
  const one = async (id: string) => (await call(launch, ADMIN, "GET")).json.checks.find((c: { id: string }) => c.id === id);
  const bucket = (answer: object) => Object.defineProperty(db.client, "storage", { configurable: true, value: { getBucket: async () => answer } });

  it("lists every step that is the owner's", async () => {
    expect((await call(launch, ADMIN, "GET")).json.ownerItems).toEqual(expect.arrayContaining(["OT-130", "OT-131", "OT-132"]));
  });

  it("says when evidence or a password is still here after it should have gone", async () => {
    expect(await one("deletion")).toMatchObject({ status: "done" });
    Object.assign(db.rows("engagements")[0], { state: "closed", closed_at: at(-400), evidence_retention_days: 365 });
    db.rows("engagement_findings")[0].evidence = "Order 1002 opened";
    expect(await one("deletion")).toMatchObject({ status: "todo", detail: expect.stringContaining("ENG-1") });
    for (const f of db.rows("engagement_findings")) f.evidence = "";
    expect(await one("deletion")).toMatchObject({ status: "done" });
    db.rows("engagements")[0].closed_at = at(-3);
    db.rows("engagement_secrets").push({ id: "s1", engagement_id: EID, erased_at: null });
    expect(await one("deletion")).toMatchObject({ status: "todo" });
  });

  it("gives the daily job two days before it calls a deletion late, and leaves a waiting retest its evidence", async () => {
    Object.assign(db.rows("engagements")[0], { state: "closed", closed_at: at(-366), evidence_retention_days: 365 });
    db.rows("engagement_findings")[0].evidence = "Order 1002 opened";
    expect(await one("deletion")).toMatchObject({ status: "done" });
    db.rows("engagements")[0].closed_at = at(-400);
    db.rows("engagement_retests").push({ id: "r1", engagement_id: EID, status: "requested", authorised_until: at(5) });
    expect(await one("deletion")).toMatchObject({ status: "done" });
  });

  it.each(["engagements", "engagement_findings", "engagement_secrets", "engagement_retests"])("couldn't check the deletions when %s can't be read", async (table) => {
    Object.assign(db.rows("engagements")[0], { state: "closed", closed_at: at(-400), evidence_retention_days: 365 });
    db.fail({ table, op: "select", message: "down" });
    expect(await one("deletion")).toMatchObject({ status: "unknown" });
  });

  it("says whether the stop switch can be read, and whether it is on", async () => {
    expect(await one("stop_switch")).toMatchObject({ status: "done", detail: expect.stringContaining("not pressed") });
    db.rows("tool_kill_switches").push({ tool_name: "offensive.all", disabled: true });
    expect(await one("stop_switch")).toMatchObject({ status: "done", detail: expect.stringContaining("pressed") });
    db.fail({ table: "tool_kill_switches", op: "select", message: "down" });
    expect(await one("stop_switch")).toMatchObject({ status: "unknown" });
  });

  it("says when the screenshot store is open to the public, and doesn't call an unread one safe", async () => {
    bucket({ data: { public: false }, error: null });
    expect(await one("screenshots")).toMatchObject({ status: "done" });
    bucket({ data: { public: true }, error: null });
    expect(await one("screenshots")).toMatchObject({ status: "todo" });
    bucket({ data: null, error: { message: "Bucket not found", status: 404 } });
    expect(await one("screenshots")).toMatchObject({ status: "todo", detail: expect.stringContaining("OT-131") });
    bucket({ data: null, error: { message: "gateway", status: 502 } });
    expect(await one("screenshots")).toMatchObject({ status: "unknown" });
  });

  it("opens a stored password's seal with today's key, without showing it", async () => {
    vi.stubEnv("CREDENTIALS_ENC_KEY", KEY);
    expect(await one("sealed_passwords")).toMatchObject({ status: "done" });
    db.rows("engagement_secrets").push({ id: "s1", engagement_id: EID, erased_at: null, secret_sealed: encryptSecret("hunter-2-only"), username_sealed: null, created_at: at(-1) });
    expect(await one("sealed_passwords")).toMatchObject({ status: "done" });
    vi.stubEnv("CREDENTIALS_ENC_KEY", "cd".repeat(32));
    const r = await call(launch, ADMIN, "GET");
    expect(r.json.checks.find((c: { id: string }) => c.id === "sealed_passwords")).toMatchObject({ status: "todo", detail: expect.stringContaining("different key") });
    expect(r.raw).not.toContain("hunter");
  });
});
