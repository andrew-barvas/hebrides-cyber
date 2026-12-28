import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const { adminMock, loadMock } = vi.hoisted(() => ({ adminMock: vi.fn(), loadMock: vi.fn() }));
vi.mock("@/lib/adminAuth", () => ({ requireAdmin: adminMock, supabaseAdmin: {} }));
vi.mock("@/lib/lookoutReportDue", () => ({ loadDueReports: loadMock }));
import handler from "@/pages/api/admin/lookout/reports-due";

async function call(method: RequestMethod = "GET") {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method });
  await handler(req, res);
  return { status: res._getStatusCode(), body: res._getJSONData() };
}

describe("/api/admin/lookout/reports-due", () => {
  beforeEach(() => {
    adminMock.mockReset().mockResolvedValue("admin");
    loadMock.mockReset().mockResolvedValue([{ customer: "u" }]);
  });

  it("answers admins only, and only GET", async () => {
    expect(await call()).toEqual({ status: 200, body: { due: [{ customer: "u" }] } });
    expect((await call("POST")).status).toBe(405);
    adminMock.mockResolvedValue(null);
    loadMock.mockClear();
    expect((await call()).status).toBe(403);
    expect(loadMock).not.toHaveBeenCalled();
  });

  it("says when it couldn't look", async () => {
    loadMock.mockRejectedValue(new Error("down"));
    expect(await call()).toEqual({ status: 500, body: { error: "down" } });
  });
});
