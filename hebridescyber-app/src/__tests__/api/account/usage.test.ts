import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const m = vi.hoisted(() => ({ auth: vi.fn(), load: vi.fn() }));
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: m.auth, supabaseAdmin: {} }));
vi.mock("@/lib/accountUsage", () => ({ loadAccountUsage: m.load }));

import handler from "@/pages/api/account/usage";

async function call(method: RequestMethod = "GET", query = {}) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query });
  await handler(req, res);
  return res;
}

describe("/api/account/usage", () => {
  beforeEach(() => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    m.auth.mockReset().mockResolvedValue({ ownerId: "u1", via: "session" });
    m.load.mockReset().mockResolvedValue({ devices: 1 });
  });

  it("reads the caller's own account, whatever ID is sent", async () => {
    const res = await call("GET", { id: "someone-else", owner: "someone-else" });
    expect(res._getStatusCode()).toBe(200);
    expect(res._getJSONData()).toEqual({ devices: 1 });
    expect(m.load).toHaveBeenCalledWith(expect.anything(), "u1");
  });

  it("refuses other methods, signed-out callers and API keys", async () => {
    expect((await call("POST"))._getStatusCode()).toBe(405);
    m.auth.mockResolvedValue({ ownerId: "u1", via: "key" });
    expect((await call())._getStatusCode()).toBe(403);
    m.auth.mockResolvedValue(null);
    expect((await call())._getStatusCode()).toBe(401);
    expect(m.load).not.toHaveBeenCalled();
  });

  it("hides what went wrong", async () => {
    m.load.mockRejectedValue(new Error("secret table"));
    const res = await call();
    expect(res._getStatusCode()).toBe(500);
    expect(res._getData()).not.toContain("secret table");
  });
});
