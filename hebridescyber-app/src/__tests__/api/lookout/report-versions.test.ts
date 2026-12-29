// A published Lookout report through the real routes: publish, read, correct,
// read again. Only sign-in, the audit log and the outside data are stood in for.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiHandler, NextApiRequest, NextApiResponse } from "next";
import { fakeDb, type FakeDb } from "../../helpers/fakeDb";

const m = vi.hoisted(() => ({ db: null as unknown as FakeDb, admin: vi.fn(), caller: vi.fn(), audit: vi.fn(), threats: vi.fn(), pdf: vi.fn() }));
vi.mock("@/lib/adminAuth", () => ({ requireAdmin: m.admin, supabaseAdmin: { from: (t: string) => m.db.from(t) } }));
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: m.caller, supabaseAdmin: { from: (t: string) => m.db.from(t) } }));
vi.mock("@/lib/audit", () => ({ logAuditEvent: m.audit }));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: async () => ({ allowed: true }) }));
vi.mock("@/lib/lookoutLookalikes", () => ({ loadReportLookalikes: async () => ({ available: false, newInPeriod: [], totalKnown: 0 }) }));
vi.mock("@/lib/lookoutBreaches", () => ({ loadReportBreaches: async () => ({ available: false, sites: [] }) }));
vi.mock("@/lib/reportTrends", async (orig) => ({ ...(await orig<object>()), loadReportTrends: async () => ({ available: false, sites: [], average: [] }) }));
vi.mock("@/lib/phishing/awarenessEvidence", async (orig) => ({ ...(await orig<object>()), loadAwarenessEvidence: async () => null }));
vi.mock("@/lib/threatWatch/fixReport", async (orig) => ({ ...(await orig<object>()), loadFixReport: m.threats }));
vi.mock("@/lib/htmlPdf", () => ({ renderHtmlPdf: m.pdf }));

import adminReport from "@/pages/api/admin/lookout/reports/[id]";
import adminPdf from "@/pages/api/admin/lookout/report-pdf";
import customerReport from "@/pages/api/lookout/reports/[id]";
import customerPdf from "@/pages/api/lookout/report-pdf";
import versions from "@/pages/api/lookout/report-versions";

const RID = "33333333-3333-4333-8333-333333333333";
const ITEM = "44444444-4444-4444-8444-444444444444";

async function call(handler: NextApiHandler, method: RequestMethod, o: { body?: Record<string, unknown>; query?: Record<string, string> } = {}) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body: o.body, query: { id: RID, ...o.query } });
  await handler(req, res);
  return { status: res._getStatusCode(), text: String(res._getData()), body: () => JSON.parse(String(res._getData())), res };
}
const patch = (body: Record<string, unknown>) => call(adminReport, "PATCH", { body });
const report = () => m.db.tables.lookout_reports[0];

beforeEach(() => {
  vi.unstubAllEnvs();
  m.db = fakeDb({
    lookout_reports: [{ id: RID, customer: "c1", period_start: "2026-11-25", period_end: "2026-12-25", status: "draft", summary: "First words", published_at: null, acknowledged_at: null, updated_at: "t0", last_edited_by: "ann", editors: ["ann"] }],
    lookout_report_items: [{ id: ITEM, report_id: RID, host: "a.test", check_id: "x", severity: "high", title: "Weak TLS", priority: 1, analyst_note: "", business_impact: "", fix_owner: "customer", included: true }],
  });
  m.admin.mockReset().mockResolvedValue("ann");
  m.caller.mockReset().mockResolvedValue({ ownerId: "c1", via: "session" });
  m.audit.mockReset();
  m.threats.mockReset().mockResolvedValue(null);
  m.pdf.mockReset().mockResolvedValue(Buffer.from("%PDF"));
});

describe("what the customer was sent", () => {
  it("stays the same on the page and in the PDF after the data behind it changes", async () => {
    expect((await patch({ status: "published" })).status).toBe(200);
    m.db.tables.lookout_report_items[0].title = "Something found later";
    m.threats.mockResolvedValue({ ok: false });

    const page = (await call(customerReport, "GET")).body();
    expect(page).toMatchObject({ report: { summary: "First words", status: "published" }, items: [{ title: "Weak TLS" }], threats: null });
    expect(page.report.customer).toBeUndefined();
    expect(page.versions).toEqual([{ version: 1, sha256: expect.stringMatching(/^[0-9a-f]{64}$/), published_at: expect.any(String), content_deleted_at: null }]);
    for (const pdf of [customerPdf, adminPdf]) {
      const html = (await call(pdf, "GET", { query: { format: "html" } })).text;
      expect(html).toContain("Weak TLS");
      expect(html).not.toContain("Something found later");
    }
  });

  it("can be downloaded copy by copy, earlier ones unchanged", async () => {
    await patch({ status: "published" });
    const first = (await call(versions, "GET", { query: { version: "1" } })).text;
    expect((await patch({ summary: "Corrected words", items: [{ id: ITEM, analyst_note: "Fixed a mistake" }] })).status).toBe(200);
    expect((await call(customerReport, "GET")).body()).toMatchObject({ report: { summary: "Corrected words" }, items: [{ analyst_note: "Fixed a mistake" }] });
    const again = await call(versions, "GET", { query: { version: "1" } });
    expect(again.text).toBe(first);
    expect(again.res.getHeader("Content-Disposition")).toBe('attachment; filename="lookout-report-2026-12-25-v1.json"');
    expect((await call(versions, "GET")).body().versions.map((v: { version: number }) => v.version)).toEqual([2, 1]);
    expect(m.audit).toHaveBeenLastCalledWith(expect.anything(), expect.objectContaining({ action: "lookout_report.edited", metadata: expect.objectContaining({ version: 2 }) }));
  });

  it("is only for the customer it was written for, and only while it's published", async () => {
    await patch({ status: "published" });
    m.caller.mockResolvedValue({ ownerId: "someone-else", via: "session" });
    expect((await call(versions, "GET")).status).toBe(404);
    expect((await call(versions, "GET", { query: { version: "1" } })).status).toBe(404);
    m.caller.mockResolvedValue(null);
    expect((await call(versions, "GET")).status).toBe(401);
    m.caller.mockResolvedValue({ ownerId: "c1", via: "session" });
    await patch({ status: "draft" });
    expect((await call(versions, "GET", { query: { version: "1" } })).status).toBe(404);
  });

  it("refuses a bad version number, an unknown one and other methods", async () => {
    await patch({ status: "published" });
    for (const [version, status] of [["0", 400], ["x", 400], ["1.5", 400], ["9", 404]] as const) expect((await call(versions, "GET", { query: { version } })).status, version).toBe(status);
    expect((await call(versions, "POST")).status).toBe(405);
    m.db.failing.lookout_report_versions = { message: "secret detail" };
    for (const got of [await call(versions, "GET"), await call(versions, "GET", { query: { version: "1" } }), await call(customerReport, "GET"), await call(customerPdf, "GET")]) {
      expect(got.status).toBe(500);
      expect(got.text).not.toContain("secret detail");
    }
  });
});

describe("publishing", () => {
  it("doesn't publish a report it couldn't keep a full copy of", async () => {
    m.threats.mockResolvedValue({ ok: false });
    const got = await patch({ status: "published" });
    expect(got.status).toBe(500);
    expect(got.body().error).toMatch(/still a draft/);
    expect(report()).toMatchObject({ status: "draft", published_at: null });
    expect(m.audit).not.toHaveBeenCalled();
  });

  it("says so when a correction was saved but not kept", async () => {
    await patch({ status: "published" });
    m.threats.mockResolvedValue({ ok: false });
    expect((await patch({ summary: "New" })).body().error).toMatch(/Save again/);
  });

  it("won't undo the customer's confirmation when it lands first", async () => {
    await patch({ status: "published" });
    const from = m.db.from;
    let reads = 0;
    m.db.from = (t) => {
      const q = from(t);
      if (t === "lookout_reports" && ++reads === 2) report().status = "acknowledged";
      return q;
    };
    expect((await patch({ status: "draft" })).status).toBe(409);
    expect(report().status).toBe("acknowledged");
  });

  it("records who last changed it, and whether a second person published it", async () => {
    m.admin.mockResolvedValue("bob");
    await patch({ status: "published" });
    expect(report().last_edited_by).toBe("ann");
    expect(m.audit).toHaveBeenLastCalledWith(expect.anything(), expect.objectContaining({ action: "lookout_report.published", metadata: expect.objectContaining({ second_person: true, version: 1 }) }));
    await patch({ status: "draft" });
    await patch({ summary: "Bob's words", status: "published" });
    expect(report().last_edited_by).toBe("bob");
    expect(m.audit).toHaveBeenLastCalledWith(expect.anything(), expect.objectContaining({ metadata: expect.objectContaining({ second_person: false }) }));
  });
});

describe("while a report is being saved", () => {
  const justNow = () => new Date().toISOString();

  it("is held for the length of the save, then released with a new date", async () => {
    const from = m.db.from;
    const during: unknown[] = [];
    m.db.from = (t) => {
      if (t === "lookout_report_items") during.push(report().save_started_at);
      return from(t);
    };
    expect((await patch({ items: [{ id: ITEM, analyst_note: "n" }] })).status).toBe(200);
    expect(during[0]).toEqual(expect.any(String));
    expect(report().save_started_at).toBeNull();
    expect(report().updated_at).not.toBe(during[0]);
  });

  it("can't be published or edited by anyone else, until that save is clearly dead", async () => {
    report().save_started_at = justNow();
    expect((await patch({ status: "published" })).status).toBe(409);
    expect((await patch({ summary: "Mine" })).status).toBe(409);
    expect(report()).toMatchObject({ status: "draft", summary: "First words" });
    report().save_started_at = "2026-12-01T00:00:00.000Z";
    expect((await patch({ summary: "Mine" })).status).toBe(200);
  });

  it("is released when a finding can't be saved", async () => {
    m.db.failing.lookout_report_items = { message: "down" };
    expect((await patch({ items: [{ id: ITEM, analyst_note: "n" }] })).status).toBe(500);
    expect(report().save_started_at).toBeNull();
  });
});

describe("confirming it has been read", () => {
  const ack = (version?: number | null) => call(customerReport, "POST", { body: { action: "acknowledge", ...(version === undefined ? {} : { version }) } });

  it("counts only for the version the customer had open", async () => {
    await patch({ status: "published" });
    expect((await call(customerReport, "GET")).body().keptVersion).toBe(1);
    await patch({ summary: "Corrected words" });
    expect((await ack(1)).status).toBe(409);
    expect((await ack()).status).toBe(409);
    expect(report().status).toBe("published");
    expect((await ack(2)).status).toBe(200);
    expect(report().status).toBe("acknowledged");
  });

  it("waits while a correction is being saved", async () => {
    await patch({ status: "published" });
    report().save_started_at = new Date().toISOString();
    expect((await ack(1)).status).toBe(409);
    expect(report().status).toBe("published");
  });

  it("works for a report published before copies were kept, or before the table exists", async () => {
    report().status = "published";
    m.db.failing.lookout_report_versions = { code: "PGRST205", message: "Could not find the table" };
    const page = (await call(customerReport, "GET")).body();
    expect(page).toMatchObject({ report: { summary: "First words" }, keptVersion: null, versions: [] });
    expect((await ack(null)).status).toBe(200);
  });
});

describe("with a second person required", () => {
  beforeEach(() => vi.stubEnv("REPORT_SECOND_REVIEWER", "true"));

  it("needs someone other than the last editor, reading the current version", async () => {
    expect((await call(adminReport, "GET")).body().sign_off).toEqual({ required: true, blocked: "yours" });
    expect((await patch({ status: "published", seen_updated_at: "t0" })).status).toBe(409);
    m.admin.mockResolvedValue("bob");
    expect((await patch({ status: "published" })).status).toBe(409);
    expect((await patch({ status: "published", seen_updated_at: "older" })).status).toBe(409);
    expect(report().status).toBe("draft");
    expect((await patch({ status: "published", seen_updated_at: "t0" })).status).toBe(200);
  });

  it("won't publish after a save that never finished", async () => {
    m.admin.mockResolvedValue("bob");
    report().save_started_at = "2026-12-01T00:00:00.000Z";
    expect((await patch({ status: "published", seen_updated_at: "t0" })).body().error).toMatch(/didn't finish/);
  });

  it("refuses an edit made straight to a published report", async () => {
    m.admin.mockResolvedValue("bob");
    await patch({ status: "published", seen_updated_at: "t0" });
    expect((await patch({ summary: "Sneaked in" })).status).toBe(409);
    expect(report().summary).toBe("First words");
  });
});

