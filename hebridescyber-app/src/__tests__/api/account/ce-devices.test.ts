import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const m = vi.hoisted(() => ({ auth: vi.fn(), gate: vi.fn(), load: vi.fn() }));
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: m.auth, supabaseAdmin: { tag: "admin" } }));
vi.mock("@/lib/deviceAgent/access", () => ({ deviceAgentGate: m.gate }));
vi.mock("@/lib/deviceAgent/ceEvidence", () => ({ loadCeDevices: m.load }));

import handler from "@/pages/api/account/ce-devices";

async function call(method: RequestMethod = "GET", query: Record<string, string> = {}) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query });
  await handler(req, res);
  return { status: res._getStatusCode(), body: res._getJSONData() };
}

describe("GET /api/account/ce-devices", () => {
  beforeEach(() => {
    m.auth.mockReset().mockResolvedValue({ ownerId: "o1", via: "session" });
    m.gate.mockReset().mockResolvedValue("ok");
    m.load.mockReset().mockResolvedValue({ ok: true, evidence: { total: 1 } });
  });

  it("reads the caller's own devices, whatever the address asks for", async () => {
    expect(await call("GET", { owner: "o2", account: "o2" })).toEqual({ status: 200, body: { evidence: { total: 1 } } });
    expect(m.load).toHaveBeenCalledWith({ tag: "admin" }, "o1", expect.any(Date));
  });

  it("refuses strangers, API keys, lower plans and other methods without reading anything", async () => {
    expect((await call("POST")).status).toBe(405);
    m.auth.mockResolvedValueOnce(null);
    expect((await call()).status).toBe(401);
    m.auth.mockResolvedValueOnce({ ownerId: "o1", via: "api_key" });
    expect((await call()).status).toBe(403);
    m.gate.mockResolvedValueOnce("denied");
    expect(await call()).toMatchObject({ status: 403, body: { code: "plan_required" } });
    m.gate.mockResolvedValueOnce("error");
    expect((await call()).status).toBe(500);
    expect(m.load).not.toHaveBeenCalled();
  });

  it("is an error, not an empty answer, when the devices can't be read", async () => {
    m.load.mockResolvedValue({ ok: false, error: { message: "timeout" } });
    const r = await call();
    expect(r.status).toBe(500);
    expect(JSON.stringify(r.body)).not.toContain("timeout");
  });
});
