import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const { auth, limit, build, audit } = vi.hoisted(() => ({ auth: vi.fn(), limit: vi.fn(), build: vi.fn(), audit: vi.fn() }));
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: auth, supabaseAdmin: {} }));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: limit }));
vi.mock("@/lib/accountExport", () => ({ buildAccountExport: build }));
vi.mock("@/lib/audit", () => ({ logAuditEvent: audit }));

import handler from "@/pages/api/account/export";

async function call(method: RequestMethod = "GET", query: Record<string, string> = {}) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query });
  await handler(req, res);
  return res;
}

beforeEach(() => {
  auth.mockReset().mockResolvedValue({ ownerId: "ann", via: "session" });
  limit.mockReset().mockResolvedValue({ allowed: true, retryAfterSeconds: 0 });
  build.mockReset().mockResolvedValue({ ok: true, export: { account: "ann", data: {} } });
  audit.mockReset();
});

describe("GET /api/account/export", () => {
  it("needs the person signed in, not an API key", async () => {
    expect((await call("POST"))._getStatusCode()).toBe(405);
    auth.mockResolvedValueOnce(null);
    expect((await call())._getStatusCode()).toBe(401);
    auth.mockResolvedValueOnce({ ownerId: "ann", via: "key" });
    expect((await call())._getStatusCode()).toBe(403);
    expect(build).not.toHaveBeenCalled();
  });

  it("exports the caller's own account, whatever the request asks for, and records it", async () => {
    const res = await call("GET", { account: "bob", owner: "bob" });
    expect(res._getStatusCode()).toBe(200);
    expect(build).toHaveBeenCalledWith(expect.anything(), "ann");
    expect(JSON.parse(res._getData())).toEqual({ account: "ann", data: {} });
    expect(res.getHeader("Content-Disposition")).toMatch(/^attachment; filename="hebrides-cyber-data-\d{4}-\d{2}-\d{2}\.json"$/);
    expect(res.getHeader("Cache-Control")).toBe("no-store");
    expect(audit).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "account.data_exported", actorId: "ann", ownerId: "ann" }));
  });

  it("limits how often it runs", async () => {
    limit.mockResolvedValueOnce({ allowed: false, retryAfterSeconds: 120 });
    const res = await call();
    expect(res._getStatusCode()).toBe(429);
    expect(res.getHeader("Retry-After")).toBe("120");
    expect(limit).toHaveBeenCalledWith("ann", "account-export", { max: 3, windowSeconds: 3600 });
    expect(build).not.toHaveBeenCalled();
  });

  it("never sends part of an account as if it were all of it", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    build.mockResolvedValueOnce({ ok: false, error: { message: "assets: relation detail" } });
    const res = await call();
    expect(res._getStatusCode()).toBe(500);
    expect(res._getData()).not.toContain("relation detail");
    expect(audit).not.toHaveBeenCalled();
    vi.restoreAllMocks();
  });
});
