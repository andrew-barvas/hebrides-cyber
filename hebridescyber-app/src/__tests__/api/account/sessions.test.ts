// GET and DELETE /api/account/sessions: a person's own sign-ins, and ending them.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const { auth, rpc, audit, limit } = vi.hoisted(() => ({ auth: vi.fn(), rpc: vi.fn(), audit: vi.fn(), limit: vi.fn() }));
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: auth, supabaseAdmin: { rpc } }));
vi.mock("@/lib/audit", () => ({ logAuditEvent: audit }));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: limit }));
import handler from "@/pages/api/account/sessions";

const ME = "aaaaaaaa-0000-4000-8000-000000000001";
const HERE = "11111111-0000-4000-8000-000000000001";
const THERE = "11111111-0000-4000-8000-000000000002";
const tokenFor = (claims: object) => `h.${Buffer.from(JSON.stringify(claims)).toString("base64url")}.s`;

async function call(method: RequestMethod, body: object = {}, token = tokenFor({ session_id: HERE })) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body, headers: { authorization: `Bearer ${token}` } });
  await handler(req, res);
  return { status: res._getStatusCode(), body: res._getJSONData() as Record<string, unknown> };
}

beforeEach(() => {
  auth.mockReset().mockResolvedValue({ ownerId: ME, via: "session" });
  rpc.mockReset().mockResolvedValue({ data: 1, error: null });
  audit.mockReset();
  limit.mockReset().mockResolvedValue({ allowed: true });
});

describe("/api/account/sessions", () => {
  it("lists the caller's own sign-ins and marks this one", async () => {
    const chrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36";
    rpc.mockResolvedValue({ data: [{ id: HERE, created_at: "c1", last_active: "l1", user_agent: chrome, two_step: true }, { id: THERE, created_at: "c2", last_active: "l2", user_agent: "node", two_step: false }], error: null });
    const { status, body } = await call("GET");
    expect(status).toBe(200);
    expect(rpc).toHaveBeenCalledWith("account_sessions", { p_user: ME });
    expect(body.sessions).toEqual([
      { id: HERE, device: "Chrome on Windows", signed_in: "c1", last_active: "l1", two_step: true, current: true },
      { id: THERE, device: null, signed_in: "c2", last_active: "l2", two_step: false, current: false },
    ]);
  });

  it("ends one sign-in, and records it", async () => {
    expect(await call("DELETE", { session: THERE })).toEqual({ status: 200, body: { ended: 1 } });
    expect(rpc).toHaveBeenCalledWith("end_account_sessions", { p_user: ME, p_session: THERE, p_keep: HERE });
    expect(audit).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "session.ended", actorId: ME, ownerId: ME, metadata: { count: 1 } }));
  });

  it("ends every other one", async () => {
    expect((await call("DELETE", { others: true })).status).toBe(200);
    expect(rpc).toHaveBeenCalledWith("end_account_sessions", { p_user: ME, p_session: null, p_keep: HERE });
  });

  it("says when there was nothing to end, and records nothing", async () => {
    rpc.mockResolvedValue({ data: 0, error: null });
    expect((await call("DELETE", { session: THERE })).status).toBe(404);
    expect(await call("DELETE", { others: true })).toEqual({ status: 200, body: { ended: 0 } });
    expect(audit).not.toHaveBeenCalled();
  });

  it("won't end this one, or guess which one this is", async () => {
    expect((await call("DELETE", { session: HERE })).status).toBe(400);
    expect((await call("DELETE", { others: true }, tokenFor({}))).status).toBe(400);
    for (const bad of [{}, { session: "x" }, { others: false }, { session: THERE, others: true }]) expect((await call("DELETE", bad)).status).toBe(400);
    expect(rpc).not.toHaveBeenCalled();
  });

  it("is for a signed-in person, not a key or a visitor", async () => {
    auth.mockResolvedValue({ ownerId: ME, via: "key" });
    expect((await call("GET")).status).toBe(403);
    auth.mockResolvedValue(null);
    expect((await call("GET")).status).toBe(401);
    auth.mockResolvedValue({ ownerId: ME, via: "session" });
    expect((await call("PUT")).status).toBe(405);
  });

  it("answers a failed read or a flood as what it is", async () => {
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    rpc.mockResolvedValue({ data: null, error: { message: "down" } });
    expect((await call("GET")).status).toBe(500);
    expect((await call("DELETE", { others: true })).status).toBe(500);
    limit.mockResolvedValue({ allowed: false, retryAfterSeconds: 9 });
    expect((await call("DELETE", { others: true })).status).toBe(429);
  });
});
