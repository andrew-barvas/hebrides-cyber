// @vitest-environment node
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const m = vi.hoisted(() => ({ auth: vi.fn(), rate: vi.fn(), load: vi.fn(), trend: vi.fn(), render: vi.fn(), fileName: vi.fn(), profile: vi.fn(), account: vi.fn(), eq: vi.fn() }));
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: m.auth, supabaseAdmin: { from: () => ({ select: () => ({ eq: (...a: unknown[]) => (m.eq(...a), { maybeSingle: m.profile }) }) }) } }));
vi.mock("@/lib/findingAccess", () => ({ resolveFindingAccount: m.account }));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: m.rate }));
vi.mock("@/lib/pulse", () => ({ loadPulse: m.load }));
vi.mock("@/lib/pulseHistory", () => ({ loadPulseTrend: m.trend }));
vi.mock("@/lib/pulseSummaryPdf", () => ({ SUMMARY_CHANGE_DAYS: 30, renderPulseSummaryHtml: m.render, summaryFileName: m.fileName }));

import handler from "@/pages/api/pulse/summary-pdf";

async function call(method: RequestMethod = "GET") {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query: { owner: "someone-else" } });
  await handler(req, res);
  return res;
}

beforeEach(() => {
  m.auth.mockReset().mockResolvedValue({ ownerId: "me" });
  m.rate.mockReset().mockResolvedValue({ allowed: true, retryAfterSeconds: 0 });
  m.account.mockReset().mockResolvedValue({ ok: true, ownerId: "me", canAct: true });
  m.load.mockReset().mockResolvedValue({ generatedAt: "2026-12-26T09:00:00Z" });
  m.trend.mockReset().mockResolvedValue(null);
  m.render.mockReset().mockReturnValue("<p>x</p>");
  m.profile.mockReset().mockResolvedValue({ data: { company_name: " Ann & Co " }, error: null });
  m.eq.mockReset();
  m.fileName.mockReset().mockReturnValue("s.pdf");
  vi.spyOn(console, "error").mockImplementation(() => {});
});

describe("GET /api/pulse/summary-pdf", () => {
  it("gives the caller's own account over 30 days", async () => {
    const res = await call();
    expect(res._getStatusCode()).toBe(200);
    expect(res.getHeader("Content-Type")).toBe("application/pdf");
    expect(res.getHeader("Cache-Control")).toBe("private, no-store");
    expect(m.load).toHaveBeenCalledWith(expect.anything(), "me", expect.any(Date), { changeDays: 30, shared: false });
    expect(m.eq).toHaveBeenCalledWith("id", "me");
    expect(m.render).toHaveBeenCalledWith(expect.objectContaining({ company: "Ann & Co" }));
  });

  it("gives a team's account to someone on that team, and nothing to anyone else", async () => {
    m.account.mockResolvedValue({ ok: true, ownerId: "boss", canAct: false });
    expect((await call())._getStatusCode()).toBe(200);
    expect(m.load).toHaveBeenCalledWith(expect.anything(), "boss", expect.any(Date), { changeDays: 30, shared: true });
    expect(m.eq).toHaveBeenCalledWith("id", "boss");
    m.profile.mockResolvedValue({ data: { company_name: null, email: "boss@example.test" }, error: null });
    await call();
    expect(m.render).toHaveBeenLastCalledWith(expect.objectContaining({ company: "boss@example.test" }));
    expect(m.fileName).toHaveBeenLastCalledWith("2026-12-26T09:00:00Z", "boss@example.test");
    m.profile.mockResolvedValue({ data: null, error: { message: "down" } });
    expect((await call())._getStatusCode()).toBe(500);
    m.load.mockClear();
    m.account.mockResolvedValue({ ok: false, status: 404, error: "No such account on your teams." });
    expect((await call())._getStatusCode()).toBe(404);
    expect(m.load).not.toHaveBeenCalled();
  });

  it("does without the trend and the name when only they can't be read", async () => {
    m.trend.mockRejectedValue(new Error("down"));
    m.profile.mockResolvedValue({ data: null, error: { message: "down" } });
    expect((await call())._getStatusCode()).toBe(200);
    expect(m.render).toHaveBeenCalledWith(expect.objectContaining({ trend: null, company: null }));
  });

  it("needs a GET, a signed-in caller and room under the limit, and keeps database wording out", async () => {
    expect((await call("POST"))._getStatusCode()).toBe(405);
    m.load.mockRejectedValue(new Error("relation secret_table missing"));
    const failed = await call();
    expect(failed._getStatusCode()).toBe(500);
    expect(failed._getData()).not.toContain("secret_table");
    m.rate.mockResolvedValue({ allowed: false, retryAfterSeconds: 12 });
    expect((await call())._getStatusCode()).toBe(429);
    m.auth.mockResolvedValue(null);
    expect((await call())._getStatusCode()).toBe(401);
  });
});
