// The customer's engagement report routes, with auth, the engagement record and
// the PDF printer stubbed. Drafting and publishing are covered by
// admin-engagement-reports.test.ts.
import { describe, it, expect, vi, beforeEach } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const m = vi.hoisted(() => ({
  auth: vi.fn(),
  requireAdmin: vi.fn(),
  load: vi.fn(),
  audit: vi.fn(),
  pdf: vi.fn(),
  loadPdf: vi.fn(),
  branding: vi.fn(),
  watch: vi.fn(),
  version: vi.fn(),
}));

const EID = "e1000000-0000-4000-8000-000000000001";
const RID = "r1000000-0000-4000-8000-000000000001";
const OWNER = "a1000000-0000-4000-8000-000000000001";
const OTHER = "a3000000-0000-4000-8000-000000000003";

type Call = { table: string; op: "select" | "update"; filters: Array<[string, string, unknown]>; columns?: string; payload?: unknown };
let calls: Call[];
let reportRow: Record<string, unknown> | null;
let reportError: { message: string } | null;
let itemOver: Record<string, unknown> = {};
let ackRow: Record<string, unknown> | null;
let findingsError: { message: string } | null = null;

function respond(c: Call): { data: unknown; error: unknown } {
  if (c.table === "engagement_reports") {
    if (c.op === "update") return { data: ackRow, error: null };
    return { data: reportRow, error: reportError };
  }
  if (c.table === "engagement_report_items") return { data: [{ id: "i1", host: "a.example", priority: 1, ...itemOver }], error: null };
  if (c.table === "engagement_findings") return { data: [{ id: "f1", host: "a.example", check_id: "manual:1", area: "ATHZ", cve_ids: ["CVE-2026-12345"] }], error: findingsError };
  return { data: null, error: null };
}

function builder(table: string) {
  const call: Call = { table, op: "select", filters: [] };
  calls.push(call);
  let after = false;
  const b: Record<string, unknown> = {
    // The next page of a list read in full (pagedRead.ts): nothing more.
    gt: () => ((after = true), b),
    in: () => b,
    select: (cols: string) => ((call.columns ??= cols), b),
    order: () => b,
    limit: () => b,
    eq: (col: string, val: unknown) => (call.filters.push(["eq", col, val]), b),
    is: (col: string, val: unknown) => (call.filters.push(["is", col, val]), b),
    update: (p: unknown) => ((call.op = "update"), (call.payload = p), b),
    maybeSingle: async () => respond(call),
    then: (r: (v: unknown) => void) => r(after ? { data: [], error: null } : respond(call)),
  };
  return b;
}

vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: m.auth, supabaseAdmin: { from: (t: string) => builder(t) } }));
vi.mock("@/lib/adminAuth", () => ({ requireAdmin: m.requireAdmin, supabaseAdmin: {} }));
vi.mock("@/lib/testFindingWatch", async (original) => ({ ...(await original<object>()), findReturned: m.watch }));
vi.mock("@/lib/engagementReportVersions", () => ({ versionOf: m.version }));
vi.mock("@/lib/audit", () => ({ logAuditEvent: m.audit }));
vi.mock("@/lib/htmlPdf", async (original) => ({ ...(await original<typeof import("@/lib/htmlPdf")>()), renderHtmlPdf: m.pdf }));
vi.mock("@/lib/engagements", async (original) => ({ ...(await original<typeof import("@/lib/engagements")>()), loadEngagement: m.load }));
vi.mock("@/lib/engagementReportPdf", async (original) => ({
  ...(await original<typeof import("@/lib/engagementReportPdf")>()),
  loadEngagementReportForPdf: m.loadPdf,
  loadReportBranding: m.branding,
}));

import reportHandler from "@/pages/api/engagements/[id]/report";
import pdfHandler from "@/pages/api/engagements/[id]/report-pdf";
import docxHandler from "@/pages/api/engagements/[id]/report-docx";
import jsonHandler from "@/pages/api/engagements/[id]/report-json";

type Handler = (req: NextApiRequest, res: NextApiResponse) => Promise<unknown>;
async function call(handler: Handler, method: RequestMethod, body?: unknown, query: Record<string, string> = {}) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query: { id: EID, ...query }, body: body as Record<string, unknown> });
  await handler(req, res);
  return res;
}
const json = (res: ReturnType<typeof createMocks>["res"]) => JSON.parse(res._getData() || "{}") as Record<string, unknown>;

beforeEach(() => {
  itemOver = {};
  findingsError = null;
  m.version.mockReset().mockResolvedValue({ ok: true, data: { version: 2, sha256: "abc", matches: false } });
  m.watch.mockReset().mockResolvedValue(new Map());
  calls = [];
  reportRow = { id: RID, status: "published", summary: "S", published_at: "2026-12-10T00:00:00Z", acknowledged_at: null };
  reportError = null;
  ackRow = { id: RID, status: "acknowledged", acknowledged_at: "2026-12-11T00:00:00Z" };
  m.auth.mockReset().mockResolvedValue({ ownerId: OWNER, via: "session" });
  m.requireAdmin.mockReset().mockResolvedValue(null);
  m.load.mockReset().mockResolvedValue({ status: "ok", data: { id: EID, owner: OWNER, state: "reported", reference: "ENG-1" } });
  m.audit.mockReset();
  m.pdf.mockReset().mockResolvedValue(Buffer.from("%PDF-1.7"));
  m.branding.mockReset().mockResolvedValue(undefined);
  m.loadPdf.mockReset().mockResolvedValue({
    owner: OWNER,
    engagementId: EID,
    engagement: { reference: "ENG-1", customer_name: null, window_start: null, window_end: null, roe_document_ref: null, roe_signed_at: null },
    report: { status: "published", summary: "S", published_at: null, acknowledged_at: null },
    items: [],
    inScope: [],
    outOfScope: [],
  });
});

describe("GET /api/engagements/<id>/report", () => {
  it("gives a confirmed finding its related controls, and fails rather than leaving them out", async () => {
    itemOver = { check_id: "manual:1", outcome: "confirmed" };
    expect((json(await call(reportHandler, "GET")).items as Array<{ control_refs: Array<{ control: string }> }>)[0].control_refs.map((r) => r.control)).toContain("A01:2025 – Broken Access Control");
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    findingsError = { message: "secret table" };
    const res = await call(reportHandler, "GET");
    expect(res._getStatusCode()).toBe(500);
    expect(res._getData()).not.toContain("secret table");
  });

  it("needs a signed-in session, not an API key", async () => {
    m.auth.mockResolvedValue(null);
    expect((await call(reportHandler, "GET"))._getStatusCode()).toBe(401);
    m.auth.mockResolvedValue({ ownerId: OWNER, via: "key" });
    expect((await call(reportHandler, "GET"))._getStatusCode()).toBe(403);
  });

  it("hides someone else's engagement as not found", async () => {
    m.auth.mockResolvedValue({ ownerId: OTHER, via: "session" });
    expect((await call(reportHandler, "GET"))._getStatusCode()).toBe(404);
  });

  it("hides a draft, and a report that doesn't exist yet", async () => {
    reportRow = { ...reportRow, status: "draft" };
    expect((await call(reportHandler, "GET"))._getStatusCode()).toBe(404);
    reportRow = null;
    expect((await call(reportHandler, "GET"))._getStatusCode()).toBe(404);
  });

  it("gives the owner the published report and its included items, without internal ids", async () => {
    const res = await call(reportHandler, "GET");
    expect(res._getStatusCode()).toBe(200);
    expect(json(res)).toMatchObject({ report: { id: RID, status: "published" }, items: [{ host: "a.example" }] });
    const items = calls.find((c) => c.table === "engagement_report_items")!;
    expect(items.filters).toEqual(expect.arrayContaining([["eq", "report_id", RID], ["eq", "included", true]]));
    expect(items.columns).not.toContain("scan_id");
  });

  it("says what later scans saw of a fixed finding, for the customer's account, and still opens when that can't be read", async () => {
    expect(json(await call(reportHandler, "GET")).returned).toEqual({});
    expect(m.watch).not.toHaveBeenCalled();
    itemOver = { check_id: "tls.expired", severity: "high", outcome: "confirmed", retest_status: "fixed", retested_at: "2027-01-01T00:00:00Z" };
    const seen = { at: "2027-01-05T00:00:00Z", seenAt: "2027-01-06T00:00:00Z" };
    m.watch.mockResolvedValue(new Map([["i1", seen]]));
    expect(json(await call(reportHandler, "GET")).returned).toEqual({ i1: seen });
    expect(m.watch).toHaveBeenCalledWith(expect.anything(), OWNER, [{ id: "i1", engagementId: EID, host: "a.example", check_id: "tls.expired", retestedAt: "2027-01-01T00:00:00Z" }]);
    vi.spyOn(console, "error").mockImplementationOnce(() => {});
    m.watch.mockRejectedValue(new Error("down"));
    const res = await call(reportHandler, "GET");
    expect(res._getStatusCode()).toBe(200);
    expect(json(res).returned).toBeNull();
  });

  it("lets an admin read it too", async () => {
    m.auth.mockResolvedValue({ ownerId: OTHER, via: "session" });
    m.requireAdmin.mockResolvedValue(OTHER);
    expect((await call(reportHandler, "GET"))._getStatusCode()).toBe(200);
  });

  it("answers a fixed message on a database error", async () => {
    reportError = { message: 'relation "engagement_reports" does not exist' };
    const res = await call(reportHandler, "GET");
    expect(res._getStatusCode()).toBe(500);
    expect(res._getData()).not.toContain("engagement_reports");
  });
});

describe("POST /api/engagements/<id>/report", () => {
  it("records the owner's acknowledgement once", async () => {
    const res = await call(reportHandler, "POST", { action: "acknowledge" });
    expect(res._getStatusCode()).toBe(200);
    const update = calls.find((c) => c.op === "update")!;
    expect(update.payload).toMatchObject({ status: "acknowledged", acknowledged_by: OWNER, acknowledged_at: expect.any(String) });
    expect(update.filters).toEqual(expect.arrayContaining([["eq", "id", RID], ["eq", "status", "published"]]));
    expect(m.audit).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "engagement_report.acknowledged", metadata: { engagement_id: EID } }));
  });

  it("refuses a second acknowledgement", async () => {
    reportRow = { ...reportRow, status: "acknowledged" };
    expect((await call(reportHandler, "POST", { action: "acknowledge" }))._getStatusCode()).toBe(409);
  });

  it("answers 409 when an acknowledgement races another", async () => {
    ackRow = null;
    expect((await call(reportHandler, "POST", { action: "acknowledge" }))._getStatusCode()).toBe(409);
  });

  it("refuses to record it for a version they haven't seen, or during a correction", async () => {
    reportRow = { ...reportRow, updated_at: "t2" };
    expect((await call(reportHandler, "POST", { action: "acknowledge", seen_updated_at: "t1" }))._getStatusCode()).toBe(409);
    expect(calls.some((c) => c.op === "update")).toBe(false);
    expect((await call(reportHandler, "POST", { action: "acknowledge", seen_updated_at: "t2" }))._getStatusCode()).toBe(200);
    expect(calls.find((c) => c.op === "update")!.filters).toEqual(expect.arrayContaining([["eq", "updated_at", "t2"], ["is", "save_started_at", null]]));
  });

  it("doesn't let an admin acknowledge for the customer", async () => {
    m.auth.mockResolvedValue({ ownerId: OTHER, via: "session" });
    m.requireAdmin.mockResolvedValue(OTHER);
    expect((await call(reportHandler, "POST", { action: "acknowledge" }))._getStatusCode()).toBe(403);
    expect(calls.some((c) => c.op === "update")).toBe(false);
  });

  it("rejects anything but acknowledge", async () => {
    expect((await call(reportHandler, "POST", { action: "delete" }))._getStatusCode()).toBe(400);
  });
});

describe("GET /api/engagements/<id>/report-json", () => {
  it("follows the same access rules", async () => {
    expect((await call(jsonHandler, "POST"))._getStatusCode()).toBe(405);
    m.auth.mockResolvedValue({ ownerId: OTHER, via: "session" });
    expect((await call(jsonHandler, "GET"))._getStatusCode()).toBe(404);
    m.auth.mockResolvedValue({ ownerId: OWNER, via: "session" });
    reportRow = { ...reportRow, status: "draft" };
    expect((await call(jsonHandler, "GET"))._getStatusCode()).toBe(404);
    expect(m.loadPdf).not.toHaveBeenCalled();
  });

  it("returns the owner's report as a file", async () => {
    const res = await call(jsonHandler, "GET");
    expect(res._getStatusCode()).toBe(200);
    expect(res.getHeader("Content-Disposition")).toBe('attachment; filename="security-testing-report-eng-1.json"');
    expect(res.getHeader("Cache-Control")).toBe("private, no-store");
    expect(json(res)).toMatchObject({ format: "security-testing-report", version: 1, engagement: { reference: "ENG-1" }, findings: [] });
  });

  it("puts the customer's downloads on record, and not one that failed", async () => {
    const taken = () => m.audit.mock.calls.map((c) => c[1]).filter((a) => a.action === "engagement_report.downloaded");
    await call(jsonHandler, "GET");
    await call(pdfHandler, "GET", undefined, { version: "board" });
    expect(taken().map((a) => a.metadata)).toEqual([{ format: "json", version: "full" }, { format: "pdf", version: "board" }]);
    m.loadPdf.mockRejectedValue(new Error("down"));
    await call(pdfHandler, "GET");
    expect(taken()).toHaveLength(2);
  });

  it("says in each download which kept copy it is, and makes none when that can't be read", async () => {
    expect(json(await call(jsonHandler, "GET")).kept_version).toEqual({ version: 2, sha256: "abc", same_content: false });
    await call(pdfHandler, "GET");
    expect(m.pdf.mock.calls.at(-1)![0]).toContain("The record has changed since version 2");
    m.version.mockResolvedValue({ ok: false, error: { message: "secret table" } });
    for (const handler of [jsonHandler, pdfHandler]) {
      const res = await call(handler, "GET");
      expect(res._getStatusCode()).toBe(500);
      expect(res._getData()).not.toContain("secret table");
    }
  });

  it("answers a fixed message when the report can't be read", async () => {
    m.loadPdf.mockRejectedValue(new Error("relation engagement_report_items broke"));
    const res = await call(jsonHandler, "GET");
    expect(res._getStatusCode()).toBe(500);
    expect(res._getData()).not.toContain("engagement_report_items");
  });
});

describe("GET /api/engagements/<id>/report-docx", () => {
  it("follows the same access rules", async () => {
    expect((await call(docxHandler, "POST"))._getStatusCode()).toBe(405);
    m.auth.mockResolvedValue({ ownerId: OTHER, via: "session" });
    expect((await call(docxHandler, "GET"))._getStatusCode()).toBe(404);
    m.auth.mockResolvedValue({ ownerId: OWNER, via: "session" });
    reportRow = { ...reportRow, status: "draft" };
    expect((await call(docxHandler, "GET"))._getStatusCode()).toBe(404);
    expect(m.loadPdf).not.toHaveBeenCalled();
  });

  it("returns the owner's report as a Word file, full or for the board", async () => {
    const res = await call(docxHandler, "GET");
    expect(res._getStatusCode()).toBe(200);
    expect(res.getHeader("Content-Disposition")).toBe('attachment; filename="security-testing-report-eng-1.docx"');
    expect(res.getHeader("Cache-Control")).toBe("private, no-store");
    expect((res._getData() as Buffer).subarray(0, 2).toString()).toBe("PK");
    expect((await call(docxHandler, "GET", undefined, { version: "board" })).getHeader("Content-Disposition")).toContain("board-summary-eng-1.docx");
    expect((await call(docxHandler, "GET", undefined, { version: "other" }))._getStatusCode()).toBe(400);
  });

  it("answers a fixed message when it can't be made", async () => {
    m.version.mockResolvedValue({ ok: false, error: { message: "secret table" } });
    expect((await call(docxHandler, "GET"))._getData()).not.toContain("secret table");
    m.loadPdf.mockRejectedValue(new Error("secret table"));
    const res = await call(docxHandler, "GET");
    expect(res._getStatusCode()).toBe(500);
    expect(res._getData()).not.toContain("secret table");
    m.loadPdf.mockResolvedValue(null);
    expect((await call(docxHandler, "GET"))._getStatusCode()).toBe(404);
  });
});

describe("GET /api/engagements/<id>/report-pdf", () => {
  it("follows the same access rules", async () => {
    m.auth.mockResolvedValue({ ownerId: OTHER, via: "session" });
    expect((await call(pdfHandler, "GET"))._getStatusCode()).toBe(404);
    m.auth.mockResolvedValue({ ownerId: OWNER, via: "session" });
    reportRow = { ...reportRow, status: "draft" };
    expect((await call(pdfHandler, "GET"))._getStatusCode()).toBe(404);
  });

  it("returns the owner's PDF", async () => {
    const res = await call(pdfHandler, "GET");
    expect(res._getStatusCode()).toBe(200);
    expect(res.getHeader("Content-Type")).toBe("application/pdf");
    expect(res.getHeader("Content-Disposition")).toBe('attachment; filename="security-testing-report-eng-1.pdf"');
    expect(m.loadPdf).toHaveBeenCalledWith(expect.anything(), RID);
  });

  it("prints the board summary from the same report, and refuses a version it doesn't have", async () => {
    const res = await call(pdfHandler, "GET", undefined, { version: "board" });
    expect(res._getStatusCode()).toBe(200);
    expect(res.getHeader("Content-Disposition")).toBe('attachment; filename="security-testing-board-summary-eng-1.pdf"');
    expect(m.pdf.mock.calls.at(-1)![0]).toContain("board summary");
    expect((await call(pdfHandler, "GET", undefined, { version: "secret" }))._getStatusCode()).toBe(400);
    m.auth.mockResolvedValue({ ownerId: OTHER, via: "session" });
    expect((await call(pdfHandler, "GET", undefined, { version: "board" }))._getStatusCode()).toBe(404);
  });

  it("answers a fixed message when printing fails", async () => {
    m.pdf.mockRejectedValue(new Error("font table engagement_report_items broke"));
    const res = await call(pdfHandler, "GET");
    expect(res._getStatusCode()).toBe(500);
    expect(res._getData()).not.toContain("engagement_report_items");
  });
});
