import { beforeEach, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const m = vi.hoisted(() => ({ access: vi.fn(), list: vi.fn(), open: vi.fn(), took: vi.fn() }));
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: vi.fn(async () => ({ ownerId: "o1", via: "session" })), supabaseAdmin: {} }));
vi.mock("@/lib/engagementReportAccess", () => ({ resolveCustomerReport: m.access, auditReportDownload: m.took }));
vi.mock("@/lib/engagementReportVersions", () => ({ listReportVersions: m.list, openReportVersion: m.open }));
import handler from "@/pages/api/engagements/[id]/report-versions";

async function call(query: Record<string, string> = {}, method: RequestMethod = "GET") {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query: { id: "e1", ...query } });
  await handler(req, res);
  return res;
}

beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => undefined);
  m.access.mockReset().mockResolvedValue({ report: { id: "r1" }, engagement: { reference: "ENG-1" } });
  m.list.mockReset().mockResolvedValue({ ok: true, data: [{ version: 1 }] });
  m.took.mockReset();
  m.open.mockReset().mockResolvedValue({ ok: true, data: { content: "{ \"a\":  1 }", sha256: "x" } });
});

it("lists the copies, and sends one byte for byte", async () => {
  expect(JSON.parse((await call())._getData())).toEqual({ versions: [{ version: 1 }] });
  expect(m.took).not.toHaveBeenCalled();
  const file = await call({ version: "2" });
  expect(m.took.mock.calls.map((c) => c.slice(1))).toEqual([["json", 2]]);
  expect(file._getData()).toBe("{ \"a\":  1 }");
  expect(m.open).toHaveBeenCalledWith(expect.anything(), "r1", 2);
  expect(String(file.getHeader("Content-Disposition"))).toMatch(/-v2\.json"$/);
});

it("answers nothing the access check refused", async () => {
  m.access.mockImplementation(async (_req: unknown, res: NextApiResponse) => (res.status(404).json({ error: "Report not found" }), null));
  expect((await call({ version: "1" })).statusCode).toBe(404);
  expect(m.open).not.toHaveBeenCalled();
});

it("refuses a bad version, a missing one and other methods, and hides database errors", async () => {
  for (const v of ["0", "x", "1.5"]) expect((await call({ version: v })).statusCode, v).toBe(400);
  m.open.mockResolvedValue({ ok: true, data: null });
  expect((await call({ version: "9" })).statusCode).toBe(404);
  expect((await call({}, "POST")).statusCode).toBe(405);
  m.open.mockResolvedValue({ ok: false, error: { message: "secret table" } });
  m.list.mockResolvedValue({ ok: false, error: { message: "secret table" } });
  for (const q of [{}, { version: "1" }]) {
    const res = await call(q as Record<string, string>);
    expect(res.statusCode).toBe(500);
    expect(res._getData()).not.toContain("secret");
  }
});
