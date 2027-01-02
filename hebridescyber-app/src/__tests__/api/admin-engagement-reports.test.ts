import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const { requireAdminMock, auditMock, loadEngagementMock, findingsMock, keepMock } = vi.hoisted(() => ({
  requireAdminMock: vi.fn(),
  auditMock: vi.fn(),
  loadEngagementMock: vi.fn(),
  findingsMock: vi.fn(),
  keepMock: vi.fn(),
}));

const EID = "11111111-1111-4111-8111-111111111111";
const RID = "22222222-2222-4222-8222-222222222222";
const ITEM = "33333333-3333-4333-8333-333333333333";
const OWNER = "44444444-4444-4444-8444-444444444444";

type Call = { table: string; op: "select" | "insert" | "update" | "delete"; filters: Array<[string, string, unknown]>; payload?: unknown };
let calls: Call[];
let reportRow: Record<string, unknown> | null;
let insertError: { code?: string; message: string } | null;
let updateMissed: boolean;
/** Every test area done, unless a test says otherwise. */
let coverage: Array<{ area: string; status: string; note: string }>;
let liveFindings: object[];
let checklist: object[];
let screenshots: object[];
/** One finished, confirmed finding on an agreed system, unless a test says otherwise. */
let items: Array<Record<string, unknown>>;
let logged: object[];
let leftovers: object[];
/** Tables whose reads fail. */
let failing: string[];

function respond(c: Call): { data: unknown; error: unknown } {
  if (c.op === "select" && failing.includes(c.table)) return { data: null, error: { message: `${c.table} is down` } };
  if (c.table === "engagement_reports") {
    if (c.op === "insert") return insertError ? { data: null, error: insertError } : { data: { id: RID, status: "draft", ...(c.payload as object) }, error: null };
    if (c.op === "update") return { data: updateMissed ? null : { ...reportRow, ...(c.payload as object) }, error: null };
    return { data: reportRow, error: null };
  }
  if (c.table === "engagement_report_items") return { data: c.op === "select" ? items : null, error: null };
  if (c.table === "engagement_coverage") return { data: coverage, error: null };
  if (c.table === "engagement_findings") return { data: liveFindings, error: null };
  if (c.table === "engagement_screenshots") return { data: screenshots, error: null };
  if (c.table === "engagement_checklist") return { data: checklist, error: null };
  if (c.table === "engagement_activity") return { data: logged, error: null };
  if (c.table === "engagement_leftovers") return { data: leftovers, error: null };
  if (c.table === "engagement_scope_hosts") return { data: [{ host: "a.example", included: true, removed_at: null }], error: null };
  if (c.table === "engagements") return { data: { evidence_deleted_at: null, coverage_lists: ["web"] }, error: null };
  if (c.table === "webhooks") return { data: [{ id: "w1", events: ["engagement.report_published"], disabled_at: null }], error: null };
  return { data: null, error: null };
}

function builder(table: string) {
  const call: Call = { table, op: "select", filters: [] };
  calls.push(call);
  const b: Record<string, unknown> = {
    select: () => b,
    order: () => b,
    limit: () => b,
    eq: (col: string, val: unknown) => (call.filters.push(["eq", col, val]), b),
    is: () => b,
    in: () => b,
    neq: (col: string, val: unknown) => (call.filters.push(["neq", col, val]), b),
    insert: (p: unknown) => ((call.op = "insert"), (call.payload = p), b),
    update: (p: unknown) => ((call.op = "update"), (call.payload = p), b),
    upsert: (p: unknown) => ((call.op = "insert"), (call.payload = p), b),
    delete: () => ((call.op = "delete"), b),
    single: async () => respond(call),
    maybeSingle: async () => respond(call),
    then: (r: (v: unknown) => void) => r(respond(call)),
  };
  return b;
}

vi.mock("@/lib/adminAuth", () => ({ requireAdmin: requireAdminMock, supabaseAdmin: { from: (t: string) => builder(t) } }));
vi.mock("@/lib/audit", () => ({ logAuditEvent: auditMock }));
vi.mock("@/lib/engagements", () => ({ loadEngagement: loadEngagementMock }));
vi.mock("@/lib/engagementReports", async (importOriginal) => ({ ...(await importOriginal<typeof import("@/lib/engagementReports")>()), loadEngagementFindings: findingsMock }));

vi.mock("@/lib/engagementReportVersions", () => ({ keepReportVersion: keepMock }));

import { COVERAGE_AREAS } from "@/lib/engagementCoverage";
import indexHandler from "@/pages/api/admin/engagement-reports/index";
import itemHandler from "@/pages/api/admin/engagement-reports/[id]";

type Handler = (req: NextApiRequest, res: NextApiResponse) => Promise<unknown>;
async function call(handler: Handler, method: RequestMethod, opts: { body?: unknown; query?: Record<string, string> } = {}) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body: opts.body as Record<string, unknown>, query: opts.query });
  await handler(req, res);
  return { status: res._getStatusCode(), body: JSON.parse(res._getData() || "{}") as Record<string, unknown> };
}

beforeEach(() => {
  keepMock.mockReset().mockResolvedValue({ ok: true, data: { version: 1, sha256: "a".repeat(64) } });
  coverage = COVERAGE_AREAS.map((a) => ({ area: a.id, status: "done", note: "" }));
  checklist = [];
  liveFindings = [];
  screenshots = [];
  items = [{ id: ITEM, priority: 1, host: "a.example", check_id: "headers.hsts", severity: "medium", title: "Missing HSTS", included: true, outcome: "confirmed", evidence: "No header", business_impact: "Visitors can be redirected", remediation: "Add it", analyst_note: "", cvss_vector: null, retest_status: "not_retested" }];
  logged = [{ id: "log-1" }];
  leftovers = [];
  failing = [];
});

function engagement(state: string) {
  return { status: "ok", data: { id: EID, owner: OWNER, state, window_start: "2026-12-01T00:00:00Z", window_end: "2026-12-05T00:00:00Z" } };
}

const FINDING = {
  host: "a.example",
  checkId: "headers.hsts",
  severity: "medium",
  title: "Missing HSTS",
  detail: "No header",
  remediation: "Add it",
  scanId: "s1",
  foundAt: "2026-12-02T00:00:00Z",
  band: null,
  hostLastScanAt: "2026-12-02T00:00:00Z",
  inHostLastScan: true,
};

beforeEach(() => {
  calls = [];
  reportRow = null;
  insertError = null;
  updateMissed = false;
  requireAdminMock.mockReset().mockResolvedValue("admin-1");
  auditMock.mockReset();
  loadEngagementMock.mockReset().mockResolvedValue(engagement("reported"));
  findingsMock.mockReset().mockResolvedValue({ ok: true, findings: [FINDING], includedHosts: ["a.example"] });
});

const reportInserts = () => calls.filter((c) => c.table === "engagement_reports" && c.op === "insert");
const itemInserts = () => calls.filter((c) => c.table === "engagement_report_items" && c.op === "insert");

describe("/api/admin/engagement-reports", () => {
  it("refuses anyone who isn't an admin", async () => {
    requireAdminMock.mockResolvedValue(null);
    expect((await call(indexHandler, "GET", { query: { engagementId: EID } })).status).toBe(403);
    expect((await call(indexHandler, "POST", { body: { engagementId: EID } })).status).toBe(403);
  });

  it("answers no report yet for an engagement without one", async () => {
    const { status, body } = await call(indexHandler, "GET", { query: { engagementId: EID } });
    expect(status).toBe(200);
    expect(body).toEqual({ report: null, items: [] });
  });

  it("sends the check with the report, says when it couldn't run, and stops once acknowledged", async () => {
    reportRow = { id: RID, engagement_id: EID, status: "draft", summary: "Testing was limited to one site." };
    const get = async () => (await call(indexHandler, "GET", { query: { engagementId: EID } })).body;
    expect((await get()).check).toEqual({ must_fix: [], worth_a_look: [] });
    expect((await get()).scanner_results).toMatchObject({ total: 1, confirmed: 1 });
    logged = [];
    expect((await get()).check).toMatchObject({ must_fix: [{ rule: "empty_log" }] });
    failing = ["engagement_activity"];
    expect(await get()).toMatchObject({ report: { id: RID }, check: { error: "engagement_activity is down" }, scanner_results: null });
    reportRow = { ...reportRow, status: "acknowledged" };
    expect((await get()).check).toBeNull();
  });

  it("won't draft before testing could have started", async () => {
    loadEngagementMock.mockResolvedValue(engagement("scoped"));
    const { status } = await call(indexHandler, "POST", { body: { engagementId: EID } });
    expect(status).toBe(409);
    expect(reportInserts()).toHaveLength(0);
  });

  it("drafts a report with its items and audits it without hostnames", async () => {
    const { status, body } = await call(indexHandler, "POST", { body: { engagementId: EID } });
    expect(status).toBe(201);
    expect(body).toMatchObject({ items: 1, dropped: 0 });
    expect(reportInserts()[0].payload).toMatchObject({ engagement_id: EID, owner: OWNER, created_by: "admin-1" });
    expect(itemInserts()[0].payload).toEqual([expect.objectContaining({ report_id: RID, host: "a.example", check_id: "headers.hsts", outcome: "not_tested", priority: 1 })]);
    expect(auditMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "engagement_report.created", metadata: { engagement_id: EID, items: 1 } }));
    expect(JSON.stringify(auditMock.mock.calls)).not.toContain("a.example");
  });

  it("refuses a second report for the same engagement", async () => {
    reportRow = { id: RID, status: "draft" };
    const { status, body } = await call(indexHandler, "POST", { body: { engagementId: EID } });
    expect(status).toBe(409);
    expect(body.reportId).toBe(RID);
    expect(reportInserts()).toHaveLength(0);
  });

  it("answers 409, not 500, when two drafts race", async () => {
    insertError = { code: "23505", message: "duplicate key value violates unique constraint" };
    expect((await call(indexHandler, "POST", { body: { engagementId: EID } })).status).toBe(409);
  });

  it("rebuilds a draft's items when asked to replace it", async () => {
    reportRow = { id: RID, status: "draft" };
    const { status } = await call(indexHandler, "POST", { body: { engagementId: EID, replace: true } });
    expect(status).toBe(200);
    expect(calls.find((c) => c.table === "engagement_report_items" && c.op === "delete")?.filters).toContainEqual(["eq", "report_id", RID]);
    expect(itemInserts()).toHaveLength(1);
    expect(auditMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "engagement_report.redrafted" }));
  });

  it("doesn't touch the findings when the report was published or is being saved meanwhile", async () => {
    reportRow = { id: RID, status: "draft" };
    updateMissed = true;
    expect((await call(indexHandler, "POST", { body: { engagementId: EID, replace: true } })).status).toBe(409);
    expect(calls.find((c) => c.table === "engagement_reports" && c.op === "update")!.filters).toContainEqual(["eq", "status", "draft"]);
    reportRow = { id: RID, status: "draft", save_started_at: new Date().toISOString() };
    expect((await call(indexHandler, "POST", { body: { engagementId: EID, replace: true } })).status).toBe(409);
    expect(calls.some((c) => c.op === "delete")).toBe(false);
  });

  it("won't replace a published report", async () => {
    reportRow = { id: RID, status: "published" };
    expect((await call(indexHandler, "POST", { body: { engagementId: EID, replace: true } })).status).toBe(409);
    expect(calls.some((c) => c.op === "delete")).toBe(false);
  });

  it("answers 404 for an engagement that doesn't exist", async () => {
    loadEngagementMock.mockResolvedValue({ status: "not_found" });
    expect((await call(indexHandler, "POST", { body: { engagementId: EID } })).status).toBe(404);
  });
});

describe("/api/admin/engagement-reports/<id>", () => {
  beforeEach(() => {
    reportRow = { id: RID, engagement_id: EID, owner: OWNER, status: "draft", summary: "Testing was limited to one site." };
  });

  const patch = (body: unknown) => call(itemHandler, "PATCH", { query: { id: RID }, body });
  /** The last change to the report: the first only holds it. */
  const reportUpdate = () => calls.filter((c) => c.table === "engagement_reports" && c.op === "update").at(-1)?.payload as Record<string, unknown> | undefined;

  it("reads the report with its items", async () => {
    const { status, body } = await call(itemHandler, "GET", { query: { id: RID } });
    expect(status).toBe(200);
    expect(body).toMatchObject({ report: { id: RID }, items: [{ id: ITEM }] });
  });

  it("freezes an acknowledged report", async () => {
    reportRow = { ...reportRow, status: "acknowledged" };
    expect((await patch({ summary: "x" })).status).toBe(409);
  });

  it("won't publish while testing is still under way", async () => {
    loadEngagementMock.mockResolvedValue(engagement("in_window"));
    const { status, body } = await patch({ status: "published" });
    expect(status).toBe(409);
    expect(String(body.error)).toMatch(/testing/i);
  });

  it("won't publish without an executive summary", async () => {
    reportRow = { ...reportRow, summary: "" };
    expect((await patch({ status: "published" })).status).toBe(409);
    expect((await patch({ status: "published", summary: "  " })).status).toBe(409);
  });

  it("won't publish while a test area is unaccounted for, and names it", async () => {
    coverage = coverage.filter((c) => c.area !== "SESS");
    const { status, body } = await patch({ status: "published" });
    expect(status).toBe(409);
    expect(String(body.error)).toContain("Sessions");
    expect(reportUpdate()).toBeUndefined();
  });

  it("won't publish with an area done while its checklist isn't, however that came about", async () => {
    checklist = [{ test_id: "WSTG-ERRH-01", status: "passed", reason: "", note: "" }];
    const { status, body } = await patch({ status: "published" });
    expect(status).toBe(409);
    expect(String(body.error)).toContain("Error handling (1 test)");
    expect(reportUpdate()).toBeUndefined();
  });

  it("publishes a stopped engagement with areas not reached", async () => {
    checklist = [{ test_id: "WSTG-ERRH-01", status: "passed", reason: "", note: "" }];
    coverage = [];
    loadEngagementMock.mockResolvedValue(engagement("aborted"));
    expect((await patch({ status: "published" })).status).toBe(200);
  });

  it("won't publish what a reviewer would send back, and says what", async () => {
    items[0].business_impact = "";
    const { status, body } = await patch({ status: "published" });
    expect(status).toBe(409);
    expect(body.error).toMatch(/can't be published yet.*why it matters is empty/);
    expect(body.check).toMatchObject({ must_fix: [{ rule: "incomplete", to: `business_impact-${ITEM}` }] });
    expect(reportUpdate()).toBeUndefined();
    // Judged with the changes sent along with it.
    expect((await patch({ status: "published", items: [{ id: ITEM, business_impact: "Visitors can be redirected" }] })).status).toBe(200);
  });

  it("takes a live screenshot as a finding's evidence, not a deleted one, and won't guess when they can't be read", async () => {
    items = [{ ...items[0], evidence: "" }];
    liveFindings = [{ id: "f1", host: "a.example", check_id: "headers.hsts", severity: "medium", title: "Missing HSTS", status: "confirmed", cvss_vector: null, evidence: "", business_impact: "Visitors can be redirected", remediation: "Add it", updated_at: "2026-12-04T00:00:00Z" }];
    const shot = { id: "s1", finding_id: "f1", caption: "No header", sha256: "a".repeat(64), width: 800, height: 600, created_at: "2026-12-04T00:00:00Z", deleted_at: null };
    screenshots = [{ ...shot, caption: "", deleted_at: "2026-12-05T00:00:00Z" }];
    expect((await patch({ status: "published" })).status).toBe(409);
    screenshots = [shot];
    failing = ["engagement_screenshots"];
    expect((await patch({ status: "published" })).status).toBe(500);
    failing = [];
    expect((await patch({ status: "published" })).status).toBe(200);
  });

  it("publishes with something only worth a look, and records that it was passed", async () => {
    expect((await patch({ status: "published", summary: "One thing to fix." })).status).toBe(200);
    expect(auditMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "engagement_report.published", metadata: expect.objectContaining({ passed: ["limits"] }) }));
  });

  it.each(["engagement_report_items", "engagement_findings", "engagement_coverage", "engagement_activity", "engagement_scope_hosts", "engagements"])("doesn't publish or correct a report when %s can't be read", async (table) => {
    failing = [table];
    const { status, body } = await patch({ status: "published" });
    expect(status).toBe(500);
    expect(body.error).toMatch(/couldn't be checked, so it wasn't published.*is down/);
    reportRow = { ...reportRow, status: "published" };
    expect((await patch({ summary: "Corrected" })).status).toBe(500);
    expect(reportUpdate()).toBeUndefined();
  });

  it("lets a published report be corrected whatever else is wrong with it, but not made worse", async () => {
    reportRow = { ...reportRow, status: "published", summary: "The site is fully secure." };
    items[0].business_impact = "";
    logged = [];
    expect((await patch({ items: [{ id: ITEM, evidence: "No header on any page" }] })).status).toBe(200);
    const { status, body } = await patch({ items: [{ id: ITEM, remediation: "TODO" }] });
    expect(status).toBe(409);
    expect(body.error).toMatch(/customer can already read.*how to fix it is empty/);
    expect((await patch({ status: "draft" })).status).toBe(200);
  });

  it("publishes and audits it", async () => {
    const { status } = await patch({ status: "published" });
    expect(status).toBe(200);
    expect(reportUpdate()).toMatchObject({ status: "published", published_at: expect.any(String) });
    expect(auditMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "engagement_report.published", metadata: { engagement_id: EID, second_person: false, version: 1, sha256: "a".repeat(64) } }));
  });

  it("saves what became of the scanner results before the copy is kept, and clears it when it goes back to draft", async () => {
    liveFindings = [{ id: "f9", host: "a.example", check_id: "old", severity: "high", title: "Old", status: "ruled_out", source: "scan", rule_out_reason: "false_alarm", evidence: "", business_impact: "", remediation: "", cvss_vector: null, updated_at: "2026-12-02T00:00:00Z" }];
    keepMock.mockImplementation(async () => {
      expect(calls.find((c) => c.op === "update" && c.table === "engagement_reports")?.payload).toMatchObject({ scanner_results: { total: 2, confirmed: 1, ruled_out: { false_alarm: 1 }, open: 0 } });
      return { ok: true, data: { version: 1, sha256: "a".repeat(64) } };
    });
    expect((await patch({ status: "published" })).status).toBe(200);
    expect(keepMock).toHaveBeenCalled();
    reportRow = { ...reportRow, status: "published" };
    calls = [];
    expect((await patch({ status: "draft" })).status).toBe(200);
    expect(reportUpdate()).toMatchObject({ status: "draft", scanner_results: null });
  });

  it("won't publish while something we added is still there, then keeps what became of it", async () => {
    const left = { id: "l1", host: "a.example", kind: "account", what: "test-1", how_to_remove: "Users", status: "there", status_at: "2027-01-03T10:00:00Z", created_at: "2027-01-02T10:00:00Z" };
    leftovers = [left];
    const refused = await patch({ status: "published" });
    expect(refused.status).toBe(409);
    expect(JSON.stringify(refused.body)).toContain("test-1");
    leftovers = [{ ...left, status: "asked" }];
    calls = [];
    expect((await patch({ status: "published" })).status).toBe(200);
    expect(calls.find((c) => c.op === "update" && c.table === "engagement_reports")?.payload).toMatchObject({ left_behind: [{ host: "a.example", kind: "account", what: "test-1", status: "asked", status_at: "2027-01-03T10:00:00Z" }] });
    failing = ["engagement_leftovers"];
    expect((await patch({ status: "published" })).status).toBe(500);
  });

  it("won't publish with a serious scanner result nobody has answered", async () => {
    findingsMock.mockResolvedValue({ ok: true, findings: [{ ...FINDING, checkId: "never-looked-at", severity: "critical" }], includedHosts: ["a.example"] });
    const { status, body } = await patch({ status: "published" });
    expect(status).toBe(409);
    expect(body.error).toMatch(/1 high or critical result has no answer/);
  });

  it("queues the webhook event only when it is really published", async () => {
    const queued = () => calls.filter((c) => c.table === "webhook_deliveries");
    keepMock.mockResolvedValueOnce({ ok: false, error: { message: "disk full" } });
    await patch({ status: "published" });
    expect(queued()).toEqual([]);
    expect((await patch({ status: "published" })).status).toBe(200);
    expect(queued()).toHaveLength(1);
    expect(JSON.stringify(queued()[0].payload)).toContain("engagement.report_published");
  });

  it("doesn't publish a report it couldn't keep a copy of", async () => {
    keepMock.mockResolvedValue({ ok: false, error: { message: "disk full" } });
    const { status, body } = await patch({ status: "published" });
    expect(status).toBe(500);
    expect(body.error).toMatch(/wasn't published.*disk full.*still a draft/);
    expect(calls.some((c) => c.table === "engagement_reports" && (c.payload as { status?: string } | undefined)?.status === "published")).toBe(false);
    expect(reportUpdate()).toMatchObject({ save_started_at: null });
    expect(auditMock).not.toHaveBeenCalled();
  });

  it("keeps another copy when a published report is corrected, and none for a draft", async () => {
    await patch({ summary: "Draft words" });
    expect(keepMock).not.toHaveBeenCalled();
    reportRow = { ...reportRow, status: "published", published_at: "2026-12-10T00:00:00Z" };
    expect((await patch({ summary: "Corrected" })).status).toBe(200);
    expect(keepMock).toHaveBeenCalledTimes(1);
    keepMock.mockResolvedValue({ ok: false, error: { message: "disk full" } });
    expect((await patch({ summary: "Again" })).body.error).toMatch(/changes were saved, but no copy/);
    await patch({ status: "draft" });
    expect(keepMock).toHaveBeenCalledTimes(2);
  });

  describe("with a second person required", () => {
    const seen = "2026-12-20T10:00:00+00:00";
    beforeEach(() => {
      vi.stubEnv("REPORT_SECOND_REVIEWER", "true");
      reportRow = { ...reportRow, last_edited_by: "admin-2", editors: ["admin-2"], updated_at: seen };
    });
    afterEach(() => {
      vi.unstubAllEnvs();
    });

    it("won't let whoever last changed it publish it", async () => {
      reportRow = { ...reportRow, last_edited_by: "admin-1" };
      const { status, body } = await patch({ status: "published", seen_updated_at: seen });
      expect(status).toBe(409);
      expect(body.error).toMatch(/someone else has to publish it/);
      expect(reportUpdate()).toBeUndefined();
    });

    it("won't let someone who changed it earlier publish it either", async () => {
      reportRow = { ...reportRow, editors: ["admin-1", "admin-2"] };
      expect((await patch({ status: "published", seen_updated_at: seen })).status).toBe(409);
      expect(reportUpdate()).toBeUndefined();
    });

    it("won't publish a version the reviewer hasn't seen", async () => {
      expect((await patch({ status: "published", seen_updated_at: "2026-12-19T00:00:00+00:00" })).status).toBe(409);
      expect((await patch({ status: "published" })).status).toBe(409);
      expect(reportUpdate()).toBeUndefined();
    });

    it("holds the second person to the same check", async () => {
      logged = [];
      const { status, body } = await patch({ status: "published", seen_updated_at: seen });
      expect(status).toBe(409);
      expect(body.error).toMatch(/test log is empty/);
      expect(reportUpdate()).toBeUndefined();
    });

    it("publishes for someone else who has the current version open, and records it", async () => {
      expect((await patch({ status: "published", seen_updated_at: seen })).status).toBe(200);
      expect(auditMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "engagement_report.published", metadata: expect.objectContaining({ second_person: true }) }));
    });
  });

  it("takes a published report back to draft", async () => {
    reportRow = { ...reportRow, status: "published", published_at: "2026-12-10T00:00:00Z" };
    expect((await patch({ status: "draft" })).status).toBe(200);
    expect(reportUpdate()).toMatchObject({ status: "draft", published_at: null });
    expect(auditMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "engagement_report.unpublished" }));
  });

  it("won't undo the customer's acknowledgement when it lands first", async () => {
    reportRow = { ...reportRow, status: "published" };
    updateMissed = true;
    expect((await patch({ status: "draft", items: [{ id: ITEM, outcome: "confirmed" }] })).status).toBe(409);
    expect(calls.find((c) => c.table === "engagement_reports" && c.op === "update")!.filters).toContainEqual(["eq", "status", "published"]);
    expect(calls.some((c) => c.table === "engagement_report_items" && c.op === "update")).toBe(false);
    expect(auditMock).not.toHaveBeenCalled();
  });

  it("rejects an unknown outcome", async () => {
    expect((await patch({ items: [{ id: ITEM, outcome: "pwned" }] })).status).toBe(400);
  });

  it("updates an item only within this report", async () => {
    expect((await patch({ items: [{ id: ITEM, outcome: "confirmed", retest_status: "fixed", retested_at: "2026-12-12T00:00:00Z" }] })).status).toBe(200);
    const update = calls.find((c) => c.table === "engagement_report_items" && c.op === "update")!;
    expect(update.payload).toEqual({ outcome: "confirmed", retest_status: "fixed", retested_at: "2026-12-12T00:00:00Z" });
    expect(update.filters).toEqual(expect.arrayContaining([["eq", "id", ITEM], ["eq", "report_id", RID]]));
  });

  it("dates a retest result set by hand, only when it changed", async () => {
    expect((await patch({ items: [{ id: ITEM, retest_status: "fixed" }] })).status).toBe(200);
    const [dated, saved] = calls.filter((c) => c.table === "engagement_report_items" && c.op === "update");
    expect(dated.payload).toEqual({ retested_at: expect.any(String) });
    expect(dated.filters).toEqual([["eq", "id", ITEM], ["eq", "report_id", RID], ["neq", "retest_status", "fixed"]]);
    expect(saved.payload).toEqual({ retest_status: "fixed" });
  });

  it("answers 404 for a report that doesn't exist", async () => {
    reportRow = null;
    expect((await call(itemHandler, "GET", { query: { id: RID } })).status).toBe(404);
  });
});
