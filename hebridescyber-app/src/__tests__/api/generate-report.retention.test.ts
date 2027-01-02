// Storing a report PDF also clears those kept past 90 days, as /privacy promises.
import { beforeEach, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const { sweep, upload } = vi.hoisted(() => {
  process.env.AZURE_STORAGE_CONNECTION_STRING = "AccountName=acct;AccountKey=a2V5;EndpointSuffix=core.windows.net";
  return { sweep: vi.fn(), upload: vi.fn() };
});
const row = { scan_id: "scan-1", score: 80, results: { findings: [] }, scans: { owner: "owner-1", target_url: "https://www.example.com/", created_at: "2026-10-01T00:00:00Z" } };
vi.mock("@/lib/apiAuth", () => {
  const b: Record<string, unknown> = {};
  for (const k of ["select", "eq", "order", "limit", "in", "is"]) b[k] = () => b;
  return {
    authenticateApiRequest: async () => ({ ownerId: "owner-1", via: "session" }),
    supabaseAdmin: { from: (t: string) => ({ ...b, select: () => ({ ...b, eq: () => ({ ...b, order: () => ({ limit: () => ({ maybeSingle: async () => ({ data: t === "scan_results" ? row : null, error: null }) }) }), maybeSingle: async () => ({ data: null, error: null }) }) }) }) },
  };
});
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: async () => ({ allowed: true }) }));
vi.mock("@/lib/executiveReport", () => ({ renderExecutiveReportHtml: () => "<p>r</p>" }));
vi.mock("@/lib/findingTriage", () => ({ loadTriageIndexForTarget: async () => ({ index: null }) }));
vi.mock("@/lib/planAccess", () => ({ subscriptionGrants: () => false, hasProAccess: async () => false, hasPlanAccess: async () => false }));
vi.mock("@/lib/clients", () => ({ clientFor: async () => null }));
vi.mock("@/lib/htmlPdf", () => ({ renderHtmlPdf: async () => Buffer.from("%PDF") }));
vi.mock("@/lib/reportRetention", () => ({ sweepOldFiles: sweep }));
vi.mock("@azure/storage-blob", () => ({
  BlobServiceClient: { fromConnectionString: () => ({ getContainerClient: () => ({ createIfNotExists: async () => undefined, getBlockBlobClient: () => ({ url: "https://acct.example/r.pdf", uploadData: upload }) }) }) },
  generateBlobSASQueryParameters: () => "sig=1",
  BlobSASPermissions: { parse: () => "r" },
  StorageSharedKeyCredential: class {},
}));

import handler from "@/pages/api/generate-report";

beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => undefined);
  sweep.mockReset().mockResolvedValue(undefined);
  upload.mockReset().mockResolvedValue(undefined);
});
async function download() {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method: "GET", query: { scan_id: "scan-1" } });
  await handler(req, res);
  return res;
}

it("clears old files once the new PDF is stored", async () => {
  const res = await download();
  expect(res._getStatusCode()).toBe(200);
  expect(res._getJSONData().url).toContain("r.pdf");
  expect(sweep).toHaveBeenCalledTimes(1);
  expect(sweep.mock.calls[0][0]).toContain("AccountName=acct");
});

it("doesn't when the PDF couldn't be stored", async () => {
  upload.mockRejectedValue(new Error("down"));
  expect((await download())._getStatusCode()).toBe(500);
  expect(sweep).not.toHaveBeenCalled();
});
