// @vitest-environment node
// Retests and testing letters, customer and admin routes together, against an
// in-memory database: what one side does, the other side sees.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiHandler, NextApiRequest, NextApiResponse } from "next";
import { fakeDb } from "@/__tests__/helpers/fakeDb";

const h = vi.hoisted(() => {
  const db: { current: null | { from: (t: string) => unknown; rpc: (n: string, a: Record<string, unknown>) => unknown } } = { current: null };
  return { tickets: vi.fn(), auth: vi.fn(), requireAdmin: vi.fn(), audit: vi.fn(), email: vi.fn(), proved: vi.fn(), db, client: { from: (t: string) => db.current!.from(t), rpc: (n: string, a: Record<string, unknown>) => db.current!.rpc(n, a) } };
});
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: h.auth, supabaseAdmin: h.client }));
vi.mock("@/lib/adminAuth", () => ({ requireAdmin: h.requireAdmin, supabaseAdmin: h.client }));
vi.mock("@/lib/audit", () => ({ logAuditEvent: h.audit }));
vi.mock("@/lib/engagementTickets", () => ({ followTestTicketsNow: h.tickets }));
vi.mock("@/lib/email", async (original) => ({ ...(await original<typeof import("@/lib/email")>()), sendEmail: h.email }));

vi.mock("@/lib/ownership", async (original) => ({ ...(await original<typeof import("@/lib/ownership")>()), isDomainVerifiedByOwner: h.proved }));

import retests from "@/pages/api/engagements/[id]/retests";
import letters from "@/pages/api/engagements/[id]/letters";
import adminRetests from "@/pages/api/admin/engagement-retests";
import adminReport from "@/pages/api/admin/engagement-reports/[id]";

const uuid = (n: number) => `00000000-0000-4000-9000-${String(n).padStart(12, "0")}`;
const EID = uuid(1);
const RID = uuid(2);
const [HIGH, LOW, FIXED, FALSE_POSITIVE, OUT] = [uuid(11), uuid(12), uuid(13), uuid(14), uuid(15)];
const HOUR = 3_600_000;
let db: ReturnType<typeof fakeDb>;

const item = (id: string, over: object = {}) => ({ id, report_id: RID, included: true, priority: 1, host: "a.example", severity: "high", title: `Finding ${id.slice(-2)}`, outcome: "confirmed", retest_status: "not_retested", retested_at: null, ...over });

beforeEach(() => {
  vi.stubEnv("EXPLOIT_LETTERS_ENABLED", "true");
  vi.spyOn(console, "error").mockImplementation(() => undefined);
  h.auth.mockReset().mockResolvedValue({ ownerId: "o1", via: "session" });
  h.requireAdmin.mockReset().mockResolvedValue(null);
  h.audit.mockReset();
  h.email.mockReset().mockResolvedValue({ ok: true });
  db = fakeDb(
    {
      users: [{ id: "o1", email: "customer@example.test" }],
      engagements: [{ id: EID, owner: "o1", reference: "ENG-1", state: "reported", customer_name: "Acme Ltd", window_start: "2026-12-01T00:00:00Z", window_end: "2026-12-05T00:00:00Z", retests_included: 2, retest_days: 60 }],
      engagement_reports: [{ id: RID, engagement_id: EID, owner: "o1", status: "acknowledged", summary: "S", published_at: new Date(Date.now() - HOUR).toISOString() }],
      engagement_report_items: [item(HIGH), item(LOW, { severity: "low" }), item(FIXED, { retest_status: "fixed" }), item(FALSE_POSITIVE, { outcome: "false_positive" }), item(OUT, { host: "gone.example" })],
      engagement_scope_hosts: [{ engagement_id: EID, host: "a.example", included: true, removed_at: null }, { engagement_id: EID, host: "gone.example", included: true, removed_at: "2026-12-06" }],
      engagement_coverage: [{ engagement_id: EID, area: "ATHN", status: "done", note: "" }],
      engagement_retests: [],
      engagement_letters: [],
    },
    { engagement_retests: { status: "requested", answer: "", tested_at: null, answered_at: null }, engagement_retest_items: { result: null, note: "" } },
  );
  // What record_engagement_retest does, without the locking (tests/db has the real one).
  db.functions.record_engagement_retest = (a) => {
    const retest = db.tables.engagement_retests.find((r) => r.id === a.p_retest_id);
    if (retest?.status !== a.p_from) return false;
    for (const r of a.p_results as Array<{ item_id: string; result: string; note: string }>) {
      Object.assign(db.tables.engagement_retest_items.find((i) => i.retest_id === a.p_retest_id && i.item_id === r.item_id)!, { result: r.result, note: r.note });
      Object.assign(itemRow(r.item_id), { retest_status: r.result, retested_at: a.p_tested_at });
    }
    Object.assign(retest!, { status: "done", tested_at: a.p_tested_at, answer: a.p_answer, answered_at: new Date().toISOString() });
    return true;
  };
  h.proved.mockReset().mockResolvedValue(true);
  h.db.current = db;
});

async function call(handler: NextApiHandler, method: "GET" | "POST" | "PUT" | "PATCH", body?: unknown, query: Record<string, string> = {}) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query: { id: EID, ...query }, body: body as Record<string, unknown> });
  await handler(req, res);
  const raw = res._getData();
  return { status: res._getStatusCode(), json: typeof raw === "string" && raw.startsWith("{") ? JSON.parse(raw) : {}, raw, headers: res._getHeaders() };
}
const ask = (over: object = {}) => call(retests, "POST", { action: "request", itemIds: [HIGH, LOW], name: "A Person", role: "Director", agree: true, ...over });
async function asAdmin(body: object) {
  h.requireAdmin.mockResolvedValueOnce("admin-1");
  return call(adminRetests, "POST", { engagementId: EID, ...body });
}
const record = (retestId: string, over: object = {}) =>
  asAdmin({ action: "record", retestId, testedAt: new Date().toISOString(), results: [{ itemId: HIGH, result: "fixed", note: "Gone" }, { itemId: LOW, result: "still_present", note: "Still there" }], ...over });
const itemRow = (id: string) => db.tables.engagement_report_items.find((i) => i.id === id)!;

describe("asking for a retest", () => {
  it("offers only findings worth testing again, on systems still in scope", async () => {
    const { status, json } = await call(retests, "GET");
    expect(status).toBe(200);
    expect(json.items.map((i: { id: string }) => i.id)).toEqual([HIGH, LOW]);
    expect(json.terms).toMatchObject({ left: 2, problem: null });
  });

  describe("and the work list", () => {
    const LATER = "2026-12-20T00:00:00Z";
    beforeEach(() => {
      const check = (row: Record<string, unknown>) => Object.assign(row, { check_id: `check-${String(row.id).slice(-2)}`, remediation: "", business_impact: "" });
      db.tables.engagement_report_items.forEach(check);
      itemRow(FIXED).retested_at = "2026-12-10T00:00:00Z";
      Object.assign(db.tables, {
        engagement_findings: [], engagement_risk_decisions: [], finding_triage: [], finding_lifecycle: [],
        engagement_finding_work: [{ id: "w1", engagement_id: EID, owner: "o1", host: "a.example", check_id: itemRow(LOW).check_id, status: "fixed", status_at: LATER, assignee: null, due_on: null, issue_key: null, issue_url: null, updated_at: LATER }],
      });
    });
    const seenAgain = () => db.tables.finding_lifecycle.push({ id: "l1", owner: "o1", target_host: "a.example", check_id: itemRow(FIXED).check_id, first_seen_at: LATER, last_seen_at: LATER, resolved_at: null });
    const listed = async () => (await call(retests, "GET")).json;

    it("says which findings are marked as fixed", async () => {
      const json = await listed();
      expect(json.work_read).toBe(true);
      expect(json.items).toMatchObject([{ id: HIGH, marked_fixed: false, returned: false }, { id: LOW, marked_fixed: true, returned: false }]);
    });

    it("lets one that has come back since its retest be tested again, and only then", async () => {
      expect((await ask({ itemIds: [FIXED] })).status).toBe(400);
      seenAgain();
      expect((await listed()).items.find((i: { id: string }) => i.id === FIXED)).toMatchObject({ returned: true, marked_fixed: false });
      expect((await ask({ itemIds: [FIXED] })).status).toBe(201);
    });

    it("still takes a request when it can't be read, but not for one that may have come back", async () => {
      seenAgain();
      db.failing.engagement_finding_work = { message: "secret table" };
      expect(await listed()).toMatchObject({ work_read: false, items: [{ id: HIGH, marked_fixed: false }, { id: LOW, marked_fixed: false }] });
      const refused = await ask({ itemIds: [FIXED] });
      expect(refused.status).toBe(503);
      expect(refused.raw).not.toContain("secret table");
      expect(db.tables.engagement_retests).toHaveLength(0);
      expect((await ask()).status).toBe(201);
    });
  });

  it("stores who gave permission, for what and until when, in our words", async () => {
    expect((await ask()).status).toBe(201);
    const [stored] = db.tables.engagement_retests;
    expect(stored).toMatchObject({ authorised_by_name: "A Person", authorised_by_role: "Director", requested_by: "o1", status: "requested" });
    expect(stored.authorised_text).toMatch(/permission to test the chosen findings again on a\.example until/);
    expect(Date.parse(String(stored.authorised_until)) - Date.now()).toBeLessThanOrEqual(30 * 24 * HOUR);
    expect(h.email.mock.calls[0][0].html).not.toMatch(/a\.example|Finding/);
  });

  it.each([
    ["without agreeing", { agree: false }, 400],
    ["without a name", { name: " " }, 400],
    ["for a finding already fixed", { itemIds: [FIXED] }, 400],
    ["for a system no longer in scope", { itemIds: [HIGH, OUT] }, 400],
    ["for someone else's finding", { itemIds: [uuid(99)] }, 400],
  ])("refuses %s", async (_what, over, status) => {
    expect((await ask(over)).status).toBe(status);
    expect(db.tables.engagement_retests).toHaveLength(0);
  });

  it("is the owner's to ask, from their own session", async () => {
    h.auth.mockResolvedValue({ ownerId: "admin-1", via: "session" });
    h.requireAdmin.mockResolvedValue("admin-1");
    expect((await ask()).status).toBe(403);
    expect((await call(retests, "GET")).status).toBe(200);
    h.auth.mockResolvedValue({ ownerId: "o1", via: "key" });
    expect((await ask()).status).toBe(403);
    expect((await call(retests, "PUT")).status).toBe(405);
  });

  it("allows one at a time, even when two arrive together", async () => {
    await ask();
    expect((await ask()).status).toBe(409);
    // Both read "none open", then the database's unique index refuses the second.
    db.tables.engagement_retests = [];
    const from = db.from;
    db.from = (table) => {
      const q = from(table);
      if (table !== "engagement_retests") return q;
      return { ...q, insert: () => ({ select: () => ({ single: async () => ({ data: null, error: { code: "23505", message: "duplicate key" } }) }) }) };
    };
    const second = await ask();
    expect(second.status).toBe(409);
    expect(second.json.error).toMatch(/already waiting/);
  });

  it("keeps no empty request when its findings can't be saved", async () => {
    db.failing.engagement_retest_items = { message: "down" };
    expect((await ask()).status).toBe(500);
    expect(db.tables.engagement_retests).toHaveLength(0);
  });

  it("needs current proof of the domain, and warns our side when that runs out", async () => {
    await ask();
    h.proved.mockResolvedValue(false);
    h.requireAdmin.mockResolvedValue("admin-1");
    expect((await call(adminRetests, "GET", undefined, { engagementId: EID })).json.unproved).toEqual(["a.example"]);
    db.tables.engagement_retests = [];
    const refused = await ask();
    expect(refused.status).toBe(409);
    expect(refused.json.error).toMatch(/Prove you still control a\.example/);
    expect(db.tables.engagement_retests).toHaveLength(0);
  });

  it("doesn't outlive a stop that lands while it is being sent", async () => {
    h.proved.mockImplementation(async () => {
      Object.assign(db.tables.engagements[0], { state: "aborted", aborted_at: new Date().toISOString() });
      return true;
    });
    expect((await ask()).status).toBe(409);
    expect(db.tables.engagement_retests).toMatchObject([{ status: "cancelled" }]);
    expect(h.email).not.toHaveBeenCalled();
  });

  it("can be cancelled while waiting, which gives the retest back and stops the analyst", async () => {
    const { json } = await ask();
    expect((await call(retests, "POST", { action: "cancel", retestId: json.id })).status).toBe(200);
    expect((await call(retests, "POST", { action: "cancel", retestId: json.id })).status).toBe(409);
    expect((await call(retests, "GET")).json.terms.left).toBe(2);
    expect((await record(json.id)).status).toBe(409);
    expect(itemRow(HIGH).retest_status).toBe("not_retested");
  });

  it.each(["engagement_retests", "engagement_report_items", "engagement_scope_hosts"])("fails closed when %s can't be read", async (table) => {
    db.failing[table] = { message: "secret detail" };
    const { status, raw } = await call(retests, "GET");
    expect(status).toBe(500);
    expect(String(raw)).not.toContain("secret detail");
  });
});

describe("recording a retest", () => {
  it("updates the report even though it is acknowledged, tells the customer, and uses one up", async () => {
    const { json } = await ask();
    expect((await record(json.id)).status).toBe(200);
    expect(itemRow(HIGH)).toMatchObject({ retest_status: "fixed", retested_at: expect.any(String) });
    expect(itemRow(LOW).retest_status).toBe("still_present");
    expect(h.tickets).toHaveBeenLastCalledWith(expect.anything(), EID, "results");
    expect(h.email.mock.calls.at(-1)![0].to).toBe("customer@example.test");
    const after = (await call(retests, "GET")).json;
    expect(after.terms.left).toBe(1);
    expect(after.retests[0].items.map((i: { note: string }) => i.note)).toEqual(["Gone", "Still there"]);
    expect(after.items.map((i: { id: string }) => i.id)).toEqual([LOW]);
  });

  it("counts neither partly fixed nor couldn't be tested as fixed, and offers both again", async () => {
    const { json } = await ask();
    expect((await record(json.id, { results: [{ itemId: HIGH, result: "partly_fixed", note: "One page still open" }, { itemId: LOW, result: "could_not_retest", note: "The site was down" }] })).status).toBe(200);
    expect([itemRow(HIGH).retest_status, itemRow(LOW).retest_status]).toEqual(["partly_fixed", "could_not_retest"]);
    expect(h.audit.mock.calls.find((c) => c[1].action === "engagement_retest.recorded")![1].metadata).toMatchObject({ findings: 2, fixed: 0, could_not_retest: 1 });
    expect((await call(retests, "GET")).json.items.map((i: { id: string }) => i.id)).toEqual([HIGH, LOW]);
  });

  it("won't use up a retest in which nothing could be tested", async () => {
    const { json } = await ask();
    const { status, json: answer } = await record(json.id, { results: [HIGH, LOW].map((itemId) => ({ itemId, result: "could_not_retest", note: "Down" })) });
    expect(status).toBe(400);
    expect(answer.error).toMatch(/decline it/);
    expect(db.tables.engagement_retests[0].status).toBe("requested");
  });

  it("sets a date inside the customer's permission, tells them, and can take it back", async () => {
    const { json } = await ask();
    const plan = (plannedFor: string | null, retestId = json.id) => asAdmin({ action: "plan", retestId, plannedFor });
    const soon = new Date(Date.now() + 48 * HOUR).toISOString();
    expect((await plan(soon)).status).toBe(200);
    expect((await call(retests, "GET")).json.retests[0].planned_for).toBe(soon);
    const email = h.email.mock.calls.at(-1)![0];
    expect(email.to).toBe("customer@example.test");
    expect(email.html).not.toMatch(/a\.example|Finding/);
    for (const wrong of [new Date(Date.now() - HOUR), new Date(Date.now() + 31 * 24 * HOUR)]) expect((await plan(wrong.toISOString())).status).toBe(400);
    expect(db.tables.engagement_retests[0].planned_for).toBe(soon);
    expect((await plan(null)).status).toBe(200);
    expect(db.tables.engagement_retests[0].planned_for).toBeNull();
    await record(json.id);
    expect((await plan(soon)).status).toBe(409);
  });

  it.each(["published", "acknowledged"])("keeps a copy of a %s report with each result and each correction", async (status) => {
    db.tables.engagement_reports[0].status = status;
    const { json } = await ask();
    await record(json.id);
    const kept = () => (db.tables.engagement_report_versions ?? []).map((v) => JSON.parse(String(v.content)).findings.find((f: { title: string }) => f.title === itemRow(HIGH).title).retest);
    expect(kept()).toMatchObject([{ status: "fixed", note: "Gone" }]);
    expect(h.audit.mock.calls.at(-1)![1]).toMatchObject({ action: "engagement_retest.recorded", metadata: { version: 1, sha256: expect.any(String) } });
    await record(json.id, { results: [{ itemId: HIGH, result: "still_present", note: "Came back" }, { itemId: LOW, result: "still_present", note: "Still there" }] });
    expect(kept()).toMatchObject([{ status: "fixed" }, { status: "still_present", note: "Came back" }]);
  });

  it("keeps the result when no copy could be kept, says so, and keeps one when it is recorded again", async () => {
    db.tables.webhooks = [{ id: "w1", owner: "o1", events: ["engagement.retest_recorded"], disabled_at: null }];
    const { json } = await ask();
    db.failing.engagement_report_versions = { message: "disk full" };
    const { status, json: answer } = await record(json.id);
    expect(status).toBe(500);
    expect(answer.error).toMatch(/results are saved.*no copy.*disk full.*record them again with/);
    expect(itemRow(HIGH).retest_status).toBe("fixed");
    const emails = h.email.mock.calls.filter((c) => c[0].subject.includes("your retest is done"));
    expect(emails).toHaveLength(1);
    expect(h.audit.mock.calls.some((c) => c[1].action === "engagement_retest.recorded")).toBe(true);
    db.failing = {};
    expect((await record(json.id)).status).toBe(200);
    expect(db.tables.engagement_report_versions).toHaveLength(1);
    // Told once, the first time: recording them again is a correction.
    expect(db.tables.webhook_deliveries).toHaveLength(1);
    expect(h.email.mock.calls.filter((c) => c[0].subject.includes("your retest is done"))).toHaveLength(1);
  });

  it("needs a result for every finding, tested while permission lasted", async () => {
    const { json } = await ask();
    const one = { itemId: HIGH, result: "fixed", note: "Gone" };
    expect((await record(json.id, { results: [one] })).status).toBe(400);
    expect((await record(json.id, { results: [one, one] })).status).toBe(400);
    expect((await record(json.id, { results: [one, { itemId: FIXED, result: "fixed", note: "x" }] })).status).toBe(400);
    expect((await record(json.id, { testedAt: new Date(Date.now() - HOUR).toISOString() })).status).toBe(400);
    expect((await record(json.id, { testedAt: new Date(Date.now() + HOUR).toISOString() })).status).toBe(400);
    expect((await record(json.id, { testedAt: new Date(Date.now() + 40 * 24 * HOUR).toISOString() })).status).toBe(400);
    expect((await record(uuid(99))).status).toBe(404);
    expect(itemRow(HIGH).retest_status).toBe("not_retested");
  });

  it("queues one webhook event for the results, and none for a correction", async () => {
    db.tables.webhooks = [{ id: "w1", owner: "o1", events: ["engagement.retest_recorded"], disabled_at: null }];
    const { id } = (await ask()).json;
    expect(db.tables.webhook_deliveries ?? []).toEqual([]);
    expect((await record(id)).status).toBe(200);
    expect((await record(id)).status).toBe(200);
    expect(db.tables.webhook_deliveries).toHaveLength(1);
    expect(JSON.stringify(db.tables.webhook_deliveries)).not.toMatch(/a\.example|Still there|Gone/);
  });

  it("lets only the latest be corrected, without a second email", async () => {
    const first = (await ask()).json.id;
    await record(first);
    const emails = h.email.mock.calls.length;
    const wrong = [{ itemId: HIGH, result: "still_present", note: "Came back" }, { itemId: LOW, result: "still_present", note: "Still there" }];
    expect((await record(first, { results: wrong })).status).toBe(200);
    expect(itemRow(HIGH).retest_status).toBe("still_present");
    expect(h.email.mock.calls.length).toBe(emails);
    expect(h.audit.mock.calls.at(-1)![1].action).toBe("engagement_retest.corrected");
    db.tables.engagement_retests[0].requested_at = new Date(Date.now() - HOUR).toISOString();
    await ask();
    expect((await record(first)).status).toBe(409);
  });

  it("takes no result from after the engagement was stopped", async () => {
    const { json } = await ask();
    await record(json.id);
    db.tables.engagements[0].aborted_at = new Date(Date.now() - 1000).toISOString();
    expect((await record(json.id)).json.error).toMatch(/stopped before that time/);
  });

  it("changes nothing when the customer cancels at the same moment", async () => {
    const { json } = await ask();
    db.functions.record_engagement_retest = () => false;
    expect((await record(json.id)).status).toBe(409);
    expect(itemRow(HIGH).retest_status).toBe("not_retested");
  });

  it("can be declined with a reason, at no cost to the customer", async () => {
    const { json } = await ask();
    expect((await asAdmin({ action: "decline", retestId: json.id, answer: " " })).status).toBe(400);
    expect((await asAdmin({ action: "decline", retestId: json.id, answer: "The site is down" })).status).toBe(200);
    expect((await asAdmin({ action: "decline", retestId: json.id, answer: "Again" })).status).toBe(409);
    expect((await call(retests, "GET")).json).toMatchObject({ terms: { left: 2 }, retests: [{ status: "declined", answer: "The site is down" }] });
  });

  it("is for admins, who also set the terms", async () => {
    expect((await call(adminRetests, "GET", undefined, { engagementId: EID })).status).toBe(403);
    expect((await asAdmin({ action: "terms", retestsIncluded: 0, retestDays: 30 })).status).toBe(200);
    expect((await ask()).json.error).toMatch(/aren't included/);
    h.requireAdmin.mockResolvedValue("admin-1");
    expect((await call(adminRetests, "GET", undefined, { engagementId: EID })).json).toEqual({ terms: { retests_included: 0, retest_days: 30 }, retests: [], unproved: [] });
    expect((await call(adminRetests, "GET", undefined, { engagementId: "x" })).status).toBe(400);
    expect((await call(adminRetests, "GET", undefined, { engagementId: uuid(77) })).status).toBe(404);
    expect((await call(adminRetests, "PUT")).status).toBe(405);
  });

  it("leaves the retest open when saving a result fails, so it can be recorded again", async () => {
    const { json } = await ask();
    db.failing.record_engagement_retest = { message: "down" };
    expect((await record(json.id)).status).toBe(500);
    expect(db.tables.engagement_retests[0].status).toBe("requested");
    db.failing = {};
    expect((await record(json.id)).status).toBe(200);
  });
});

describe("testing letters", () => {
  const issue = (over: object = {}) => call(letters, "POST", { action: "issue", showSystems: true, showFindings: true, ...over });

  it("issues one from the report, and prints it", async () => {
    const { status, json } = await issue();
    expect(status).toBe(201);
    expect(json.letter.details).toMatchObject({ customer: "Acme Ltd", systems: ["a.example"], areas_tested: ["Sign-in"] });
    const pdf = await call(letters, "GET", undefined, { pdf: json.letter.id });
    expect(pdf.headers["content-type"]).toBe("application/pdf");
    expect((await call(letters, "GET", undefined, { pdf: uuid(99) })).status).toBe(404);
  });

  it("doesn't change when the report does", async () => {
    const { json } = await issue();
    const retest = (await ask()).json.id;
    await record(retest);
    const [old] = (await call(letters, "GET")).json.letters;
    expect(old.details).toEqual(json.letter.details);
    const fresh = (await issue()).json.letter.details.findings.find((f: { severity: string }) => f.severity === "high");
    expect(fresh.fixed).toBe(old.details.findings.find((f: { severity: string }) => f.severity === "high").fixed + 1);
  });

  it("can't be issued while switched off, but old ones can still be read and withdrawn", async () => {
    const { json } = await issue();
    vi.stubEnv("EXPLOIT_LETTERS_ENABLED", "");
    expect((await issue()).status).toBe(503);
    expect((await call(letters, "GET")).json).toMatchObject({ enabled: false, letters: [{ id: json.letter.id }] });
    expect((await call(letters, "POST", { action: "withdraw", letterId: json.letter.id })).status).toBe(200);
    expect((await call(letters, "POST", { action: "withdraw", letterId: json.letter.id })).status).toBe(409);
    expect((await call(letters, "GET", undefined, { pdf: json.letter.id })).status).toBe(410);
  });

  it("is the owner's to issue, for a finished engagement, up to a limit", async () => {
    db.tables.engagements[0].state = "aborted";
    expect((await issue()).status).toBe(409);
    db.tables.engagements[0].state = "closed";
    db.tables.engagement_letters = Array.from({ length: 20 }, (_, i) => ({ id: uuid(100 + i), engagement_id: EID, code: `C${i}`, details: {}, issued_at: "2026-12-20", withdrawn_at: null }));
    expect((await issue()).json.error).toMatch(/20 letters/);
    h.auth.mockResolvedValue({ ownerId: "admin-1", via: "session" });
    h.requireAdmin.mockResolvedValue("admin-1");
    expect((await issue()).status).toBe(403);
    expect((await call(letters, "PUT")).status).toBe(405);
  });

  it.each(["engagement_letters", "engagement_coverage", "engagement_scope_hosts"])("issues nothing when %s fails", async (table) => {
    db.failing[table] = { message: "down" };
    expect((await issue()).status).toBe(500);
    expect(db.tables.engagement_letters).toHaveLength(0);
  });
});

describe("taking a report back to draft", () => {
  const unpublish = async () => {
    db.tables.engagement_reports[0].status = "published";
    h.requireAdmin.mockResolvedValue("admin-1");
    return call(adminReport, "PATCH", { status: "draft" }, { id: RID });
  };
  it("is refused once a retest or a letter relies on it", async () => {
    await ask();
    expect((await unpublish()).json.error).toMatch(/retest/);
    // An edit in place would rewrite it just as surely.
    h.requireAdmin.mockResolvedValue("admin-1");
    expect((await call(adminReport, "PATCH", { summary: "Rewritten" }, { id: RID })).status).toBe(409);
    expect(db.tables.engagement_reports[0].summary).toBe("S");
    db.tables.engagement_retests = [];
    db.tables.engagement_letters = [{ id: uuid(50), engagement_id: EID, withdrawn_at: null }];
    expect((await unpublish()).json.error).toMatch(/Withdraw the letter/);
    db.failing.engagement_letters = { message: "down" };
    expect((await unpublish()).status).toBe(500);
    db.failing = {};
    db.tables.engagement_letters[0].withdrawn_at = "2026-12-22";
    expect((await unpublish()).status).toBe(200);
  });
});
