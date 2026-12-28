// GET /api/lookout/report-docx: who may have it, and that it holds the report.
import { inflateRawSync } from "node:zlib";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const { authMock, loadMock, rateMock } = vi.hoisted(() => ({ authMock: vi.fn(), loadMock: vi.fn(), rateMock: vi.fn() }));
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: authMock, supabaseAdmin: {} }));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: rateMock }));
vi.mock("@/lib/lookoutReportVersions", () => ({ loadLookoutReport: loadMock }));
vi.mock("@/lib/lookoutReportPdf", async (orig) => ({ ...(await orig<object>()), loadEstateGallery: async () => [] }));
vi.mock("@sentry/nextjs", () => ({ captureMessage: vi.fn(), captureException: vi.fn() }));

import handler from "@/pages/api/lookout/report-docx";

const ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const loaded = (over: Record<string, unknown> = {}) => ({
  ok: true,
  data: {
    report: { id: ID, customer: "c1", period_start: "2026-10-20", period_end: "2026-11-19", status: "published", summary: "old words", published_at: "2026-11-19T10:00:00Z", acknowledged_at: null, ...over },
    keptVersion: 1,
    content: {
      period_start: "2026-10-20", period_end: "2026-11-19", summary: "Two things to fix.", galleryScanId: null,
      items: [{ id: "i1", host: "www.example.com", severity: "high", title: "Old software", priority: 1, analyst_note: "Update it.", business_impact: "", fix_owner: "customer" }],
      lookalikes: { available: false, newInPeriod: [], totalKnown: 0 }, breaches: { available: false, sites: [] }, trends: { available: false, sites: [], average: [] }, awareness: null, threats: null, lastReport: null,
    },
  },
});

async function call(id = ID, method: RequestMethod = "GET") {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query: { id } });
  await handler(req, res);
  return res;
}
/** One file out of the .docx. */
function entry(zip: Buffer, name: string): string {
  for (let at = 0; zip.readUInt32LE(at) === 0x04034b50; ) {
    const size = zip.readUInt32LE(at + 18), nameLength = zip.readUInt16LE(at + 26), start = at + 30 + nameLength + zip.readUInt16LE(at + 28);
    const data = zip.subarray(start, start + size);
    if (zip.toString("utf8", at + 30, at + 30 + nameLength) === name) return (zip.readUInt16LE(at + 8) === 0 ? data : inflateRawSync(data)).toString("utf8");
    at = start + size;
  }
  throw new Error(`no ${name}`);
}

beforeEach(() => {
  authMock.mockReset().mockResolvedValue({ ownerId: "c1", via: "session" });
  loadMock.mockReset().mockResolvedValue(loaded());
  rateMock.mockReset().mockResolvedValue({ allowed: true });
});

describe("GET /api/lookout/report-docx", () => {
  it("gives the customer the published report as a Word file, marked as a copy", async () => {
    const res = await call();
    expect(res._getStatusCode()).toBe(200);
    expect(res.getHeader("Content-Type")).toBe("application/vnd.openxmlformats-officedocument.wordprocessingml.document");
    expect(res.getHeader("Content-Disposition")).toBe('attachment; filename="lookout-report-2026-11-19.docx"');
    expect(res.getHeader("Cache-Control")).toBe("private, no-store");
    const text = [...entry(res._getData() as Buffer, "word/document.xml").matchAll(/<w:t(?: [^>]*)?>([^<]*)<\/w:t>/g)].map((m) => m[1]).join("");
    // The kept version's words, not the row's.
    for (const words of ["Two things to fix.", "Old software", "www.example.com", "copy you can edit"]) expect(text).toContain(words);
    expect(text).not.toContain("old words");
  });

  it("hides drafts, other customers' reports and ids that aren't ids", async () => {
    for (const report of [{ status: "draft" }, { customer: "someone-else" }]) {
      loadMock.mockResolvedValue(loaded(report));
      expect((await call())._getStatusCode()).toBe(404);
    }
    loadMock.mockResolvedValue({ ok: true, data: null });
    expect((await call())._getStatusCode()).toBe(404);
    expect((await call("x"))._getStatusCode()).toBe(404);
  });

  it("needs a login, only answers GET, and is rate limited", async () => {
    expect((await call(ID, "POST"))._getStatusCode()).toBe(405);
    rateMock.mockResolvedValue({ allowed: false, retryAfterSeconds: 60 });
    expect((await call())._getStatusCode()).toBe(429);
    authMock.mockResolvedValue(null);
    expect((await call())._getStatusCode()).toBe(401);
  });

  it("doesn't pass on what went wrong", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    loadMock.mockResolvedValue({ ok: false, error: { message: "relation secret_table" } });
    const res = await call();
    expect(res._getStatusCode()).toBe(500);
    expect(JSON.stringify(res._getJSONData())).not.toContain("secret_table");
  });
});
