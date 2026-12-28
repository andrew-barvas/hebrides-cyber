import { describe, it, expect, vi, beforeEach } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const { requireAdminMock, loadMock, brandingMock, pdfMock } = vi.hoisted(() => ({
  requireAdminMock: vi.fn(),
  loadMock: vi.fn(),
  brandingMock: vi.fn(),
  pdfMock: vi.fn(),
}));

vi.mock("@/lib/adminAuth", () => ({ requireAdmin: requireAdminMock, supabaseAdmin: {} }));
vi.mock("@/lib/engagementReportVersions", () => ({ versionOf: vi.fn(async () => ({ ok: true, data: { version: 4, sha256: "a", matches: true } })) }));
vi.mock("@/lib/htmlPdf", () => ({ renderHtmlPdf: pdfMock }));
vi.mock("@/lib/engagementReportPdf", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/engagementReportPdf")>()),
  loadEngagementReportForPdf: loadMock,
  loadReportBranding: brandingMock,
}));

import handler from "@/pages/api/admin/engagement-report-pdf";

const RID = "22222222-2222-4222-8222-222222222222";

function loaded(status: "draft" | "published") {
  return {
    owner: "o1",
    engagementId: "e1",
    engagement: { reference: "ENG-1", customer_name: null, window_start: null, window_end: null, roe_document_ref: null, roe_signed_at: null },
    report: { status, summary: "S", published_at: null, acknowledged_at: null },
    items: [],
    inScope: [],
    outOfScope: [],
  };
}

async function call(query: Record<string, string>) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method: "GET", query });
  await handler(req, res);
  return res;
}

beforeEach(() => {
  requireAdminMock.mockReset().mockResolvedValue("admin-1");
  loadMock.mockReset().mockResolvedValue(loaded("draft"));
  brandingMock.mockReset().mockResolvedValue(undefined);
  pdfMock.mockReset().mockResolvedValue(Buffer.from("%PDF-1.7"));
});

describe("GET /api/admin/engagement-report-pdf", () => {
  it("is for admins only", async () => {
    requireAdminMock.mockResolvedValue(null);
    expect((await call({ id: RID }))._getStatusCode()).toBe(403);
  });

  it("answers 404 for a report that doesn't exist", async () => {
    loadMock.mockResolvedValue(null);
    expect((await call({ id: RID }))._getStatusCode()).toBe(404);
  });

  it("returns the HTML when asked", async () => {
    const res = await call({ id: RID, format: "html" });
    expect(res._getStatusCode()).toBe(200);
    expect(res.getHeader("Content-Type")).toContain("text/html");
    expect(res._getData()).toContain("Security testing report");
  });

  it("says which kept copy a published report is, and nothing for a draft", async () => {
    expect((await call({ id: RID, format: "html" }))._getData()).not.toMatch(/version \d/);
    loadMock.mockResolvedValue(loaded("published"));
    expect((await call({ id: RID, format: "html" }))._getData()).toContain("The report as kept in version 4.");
  });

  it("returns a PDF, named as a draft while it is one", async () => {
    const res = await call({ id: RID });
    expect(res._getStatusCode()).toBe(200);
    expect(res.getHeader("Content-Type")).toBe("application/pdf");
    expect(res.getHeader("Content-Disposition")).toBe('attachment; filename="draft-security-testing-report-eng-1.pdf"');
    loadMock.mockResolvedValue(loaded("published"));
    expect((await call({ id: RID })).getHeader("Content-Disposition")).toBe('attachment; filename="security-testing-report-eng-1.pdf"');
  });

  it("uses the owner's branding", async () => {
    brandingMock.mockResolvedValue({ name: "Island IT" });
    const res = await call({ id: RID, format: "html" });
    expect(brandingMock).toHaveBeenCalledWith(expect.anything(), "o1");
    expect(res._getData()).toContain("Island IT");
  });
});
