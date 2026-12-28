import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const m = vi.hoisted(() => ({ auth: vi.fn(), choose: vi.fn() }));
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: m.auth, supabaseAdmin: {} }));
vi.mock("@/lib/siteLimits", () => ({ chooseMonitoredSites: m.choose }));
import handler from "@/pages/api/account/monitored-sites";

const ID = "a1000000-0000-4000-8000-000000000001";
async function call(body: unknown = { keep: [ID] }, method: RequestMethod = "POST") {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body: body as Record<string, unknown> });
  await handler(req, res);
  return { status: res._getStatusCode(), body: JSON.parse(res._getData()) as Record<string, unknown> };
}
beforeEach(() => {
  m.auth.mockReset().mockResolvedValue({ ownerId: "me" });
  m.choose.mockReset().mockResolvedValue({ status: "ok" });
});

describe("POST /api/account/monitored-sites", () => {
  it("saves the caller's own choice", async () => {
    expect(await call()).toEqual({ status: 200, body: { ok: true } });
    expect(m.choose).toHaveBeenCalledWith({}, "me", [ID]);
  });

  it("refuses other methods, strangers and bad bodies", async () => {
    expect((await call(undefined, "GET")).status).toBe(405);
    expect((await call({ keep: ["x"] })).status).toBe(400);
    expect((await call({ keep: [] })).status).toBe(400);
    m.auth.mockResolvedValue(null);
    expect((await call()).status).toBe(401);
    expect(m.choose).not.toHaveBeenCalled();
  });

  it("explains each refusal, and hides a database error", async () => {
    m.choose.mockResolvedValueOnce({ status: "wrong_number", places: 3 });
    expect(await call()).toEqual({ status: 400, body: { error: "Your plan covers 3 of your sites. Choose 3." } });
    m.choose.mockResolvedValueOnce({ status: "not_found" });
    expect((await call()).status).toBe(404);
    m.choose.mockResolvedValueOnce({ status: "no_plan" });
    expect((await call()).status).toBe(403);
    vi.spyOn(console, "error").mockImplementation(() => {});
    m.choose.mockRejectedValueOnce(new Error("secret detail"));
    const failed = await call();
    expect(failed.status).toBe(500);
    expect(JSON.stringify(failed.body)).not.toContain("secret detail");
    vi.restoreAllMocks();
  });
});
