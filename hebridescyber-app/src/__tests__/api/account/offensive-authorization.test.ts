import { describe, it, expect, vi, beforeEach } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const { authMock, gateMock, recordMock, revokeMock, linkMock, verifiedMock, target } = vi.hoisted(() => ({
  linkMock: vi.fn(),
  verifiedMock: vi.fn(),
  authMock: vi.fn(),
  gateMock: vi.fn(),
  recordMock: vi.fn(),
  revokeMock: vi.fn(),
  target: { current: { data: { id: "t1", owner: "owner-1" }, error: null } as { data: unknown; error: unknown } },
}));

vi.mock("@/lib/apiAuth", () => {
  const b: Record<string, unknown> = {};
  for (const m of ["select", "eq"]) b[m] = () => b;
  b.maybeSingle = () => Promise.resolve(target.current);
  return { authenticateApiRequest: authMock, supabaseAdmin: { from: () => b } };
});
vi.mock("@/lib/planAccess", () => ({ planGate: gateMock }));
vi.mock("@/lib/ownership", () => ({ isDomainVerifiedByOwner: verifiedMock }));
vi.mock("@/lib/offensiveAuthorization", async (original) => ({ ...(await original<typeof import("@/lib/offensiveAuthorization")>()), recordOffensiveAuthorization: recordMock, revokeOffensiveAuthorization: revokeMock }));
vi.mock("@/lib/engagements", async (original) => ({ ...(await original<typeof import("@/lib/engagements")>()), checkAuthorizationLink: linkMock }));

import handler from "@/pages/api/account/offensive-authorization";

// Ten days out: inside the 30-day maximum.
const EXP = new Date(Date.now() + 10 * 24 * 60 * 60 * 1000).toISOString();

const URL_OK = "https://shop.example.com";

function call(method: string, body?: unknown) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method: method as "POST", body: body as Record<string, unknown> });
  return handler(req, res).then(() => res);
}

beforeEach(() => {
  authMock.mockReset().mockResolvedValue({ ownerId: "owner-1", via: "session" });
  gateMock.mockReset().mockResolvedValue("ok");
  recordMock.mockReset().mockResolvedValue({ ok: true, host: "shop.example.com", expiresAt: EXP });
  revokeMock.mockReset().mockResolvedValue({ ok: true });
  verifiedMock.mockReset().mockResolvedValue(true);
  target.current = { data: { id: "t1", owner: "owner-1" }, error: null };
});

describe("/api/account/offensive-authorization with an engagement", () => {
  const ENGAGEMENT = "e1000000-0000-4000-8000-000000000001";
  const body = { targetUrl: URL_OK, acknowledge: true, expiresAt: EXP, engagementId: ENGAGEMENT, scope: "the words on the page" };
  const agreed = { windowStart: "2026-11-01T00:00:00.000Z" };
  const accepted = (engagementExpiresAt: string | null) => ({ status: "ok", data: { ok: true, engagementExpiresAt, scope: "the words we built", agreed } });

  it("links the authorisation once the engagement accepts this host", async () => {
    linkMock.mockReset().mockResolvedValue(accepted(null));
    expect((await call("POST", body)).statusCode).toBe(200);
    expect(linkMock.mock.calls[0].slice(1)).toEqual(["owner-1", ENGAGEMENT, "shop.example.com", "the words on the page"]);
    expect(recordMock.mock.calls[0][1]).toMatchObject({ engagementId: ENGAGEMENT, scope: "the words we built", agreed });
  });

  it("never lets a linked authorisation outlast the engagement", async () => {
    const days = (n: number) => new Date(Date.now() + n * 86_400_000).toISOString();
    const engagementEnds = days(5);
    linkMock.mockReset().mockResolvedValue(accepted(engagementEnds));
    await call("POST", { ...body, expiresAt: days(20) });
    expect(recordMock.mock.calls.at(-1)?.[1]).toMatchObject({ expiresAt: engagementEnds });
    const sooner = days(2);
    await call("POST", { ...body, expiresAt: sooner });
    expect(recordMock.mock.calls.at(-1)?.[1]).toMatchObject({ expiresAt: sooner });
  });

  it.each([
    ["host_not_in_scope", 409],
    ["state_disallows", 409],
    ["terms_changed", 409],
    ["window_not_set", 409],
  ])("records nothing on %s", async (reason, status) => {
    linkMock.mockReset().mockResolvedValue({ status: "ok", data: { ok: false, reason } });
    const res = await call("POST", body);
    expect(res.statusCode).toBe(status);
    expect(res._getJSONData()).toEqual({ error: expect.stringMatching(/\.$/), reason });
    expect(recordMock).not.toHaveBeenCalled();
  });

  it("is 404 for someone else's engagement and records nothing on a failed read", async () => {
    linkMock.mockReset().mockResolvedValue({ status: "not_found" });
    expect((await call("POST", body)).statusCode).toBe(404);
    linkMock.mockReset().mockResolvedValue({ status: "error", error: { message: "down" } });
    expect((await call("POST", body)).statusCode).toBe(500);
    expect(recordMock).not.toHaveBeenCalled();
  });

  it("doesn't consult an engagement when none is named", async () => {
    linkMock.mockReset();
    expect((await call("POST", { targetUrl: URL_OK, acknowledge: true, expiresAt: EXP })).statusCode).toBe(200);
    expect(linkMock).not.toHaveBeenCalled();
    expect(recordMock.mock.calls[0][1].engagementId).toBeUndefined();
  });
});

describe("/api/account/offensive-authorization", () => {
  it("only allows POST and DELETE", async () => {
    const res = await call("GET");
    expect(res.statusCode).toBe(405);
    expect(res.getHeader("Allow")).toBe("POST, DELETE");
  });

  it("401s when unauthenticated", async () => {
    authMock.mockResolvedValue(null);
    expect((await call("POST", { targetUrl: URL_OK, acknowledge: true, expiresAt: EXP })).statusCode).toBe(401);
  });

  it("refuses an API key — consent to attack traffic needs a real session", async () => {
    authMock.mockResolvedValue({ ownerId: "owner-1", via: "api_key" });
    const res = await call("POST", { targetUrl: URL_OK, acknowledge: true, expiresAt: EXP });
    expect(res.statusCode).toBe(403);
    expect(recordMock).not.toHaveBeenCalled();
  });

  it("400s unless acknowledge is literally true", async () => {
    for (const acknowledge of [false, "true", undefined]) {
      expect((await call("POST", { targetUrl: URL_OK, acknowledge })).statusCode).toBe(400);
    }
    expect(recordMock).not.toHaveBeenCalled();
  });

  it("404s for a URL the caller doesn't monitor, before any plan check", async () => {
    target.current = { data: null, error: null };
    const res = await call("POST", { targetUrl: URL_OK, acknowledge: true, expiresAt: EXP });
    expect(res.statusCode).toBe(404);
    expect(gateMock).not.toHaveBeenCalled();
  });

  it("500s when the ownership lookup itself fails", async () => {
    target.current = { data: null, error: { message: "db" } };
    expect((await call("POST", { targetUrl: URL_OK, acknowledge: true, expiresAt: EXP })).statusCode).toBe(500);
  });

  it("403s a non-Tier-A owner and 500s when the plan can't be checked", async () => {
    gateMock.mockResolvedValue("denied");
    expect((await call("POST", { targetUrl: URL_OK, acknowledge: true, expiresAt: EXP })).statusCode).toBe(403);
    gateMock.mockResolvedValue("error");
    expect((await call("POST", { targetUrl: URL_OK, acknowledge: true, expiresAt: EXP })).statusCode).toBe(500);
    expect(recordMock).not.toHaveBeenCalled();
  });

  it("records the authorization with the default scope and its expiry", async () => {
    const res = await call("POST", { targetUrl: URL_OK, acknowledge: true, expiresAt: EXP });
    expect(res.statusCode).toBe(200);
    expect(res._getJSONData()).toEqual({ ok: true, host: "shop.example.com", expiresAt: EXP });
    expect(recordMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ owner: "owner-1", authorizedBy: "owner-1", expiresAt: EXP, scope: expect.stringContaining("Authorised offensive") }));
  });

  it("records our wording, never the caller's", async () => {
    await call("POST", { targetUrl: URL_OK, acknowledge: true, scope: "login only", expiresAt: EXP });
    expect(recordMock.mock.calls[0][1].scope).toMatch(/^Authorised offensive/);
    expect(recordMock.mock.calls[0][1].agreed).toBeUndefined();
  });

  it("requires an expiry (audit M5), and says why one is refused", async () => {
    expect((await call("POST", { targetUrl: URL_OK, acknowledge: true })).statusCode).toBe(400);
    recordMock.mockResolvedValue({ ok: false, reason: "invalid_expiry" });
    const tooFar = new Date(Date.now() + 60 * 24 * 60 * 60 * 1000).toISOString();
    const res = await call("POST", { targetUrl: URL_OK, acknowledge: true, expiresAt: tooFar });
    expect(res.statusCode).toBe(400);
    expect((res._getJSONData() as { error: string }).error).toMatch(/at most 30 days/);
  });

  it.each([
    ["unavailable", 503],
    ["invalid_url", 400],
    ["db", 500],
  ])("maps a record failure of %s to %i", async (reason, status) => {
    recordMock.mockResolvedValue({ ok: false, reason });
    expect((await call("POST", { targetUrl: URL_OK, acknowledge: true, expiresAt: EXP })).statusCode).toBe(status);
  });

  it.each([
    ["engagement_open", /engagement/i],
    ["engagement_stopped", /stopped/i],
  ])("409s, saying why, when an engagement holds the host: %s", async (reason, text) => {
    recordMock.mockResolvedValue({ ok: false, reason });
    const res = await call("POST", { targetUrl: URL_OK, acknowledge: true, expiresAt: EXP });
    expect(res.statusCode).toBe(409);
    expect(res._getJSONData()).toEqual({ error: expect.stringMatching(text), reason });
  });

  it("DELETE revokes without needing Tier A or an acknowledgement", async () => {
    gateMock.mockResolvedValue("denied");
    const res = await call("DELETE", { targetUrl: URL_OK });
    expect(res.statusCode).toBe(200);
    expect(res._getJSONData()).toEqual({ ok: true, revoked: true });
    expect(gateMock).not.toHaveBeenCalled();
  });

  it("DELETE maps a revoke failure to its status", async () => {
    revokeMock.mockResolvedValue({ ok: false, reason: "unavailable" });
    expect((await call("DELETE", { targetUrl: URL_OK })).statusCode).toBe(503);
  });
});

// Audit gap G-03: consent to attack traffic needs the caller's own proof of
// the domain, with no admin shortcut.
describe("/api/account/offensive-authorization and domain proof", () => {
  const body = { targetUrl: URL_OK, acknowledge: true, expiresAt: EXP };

  it("409s, recording nothing, when the caller hasn't verified the domain", async () => {
    verifiedMock.mockResolvedValue(false);
    const res = await call("POST", body);
    expect(res._getStatusCode()).toBe(409);
    expect((res._getJSONData() as { reason?: string }).reason).toBe("domain_not_verified");
    expect(verifiedMock).toHaveBeenCalledWith(expect.anything(), "owner-1", URL_OK);
    expect(recordMock).not.toHaveBeenCalled();
  });

  it("500s, recording nothing, when the verification lookup fails", async () => {
    verifiedMock.mockRejectedValue(new Error("db down"));
    const res = await call("POST", body);
    expect(res._getStatusCode()).toBe(500);
    expect(recordMock).not.toHaveBeenCalled();
  });

  it("lets a revoke through without domain proof", async () => {
    verifiedMock.mockResolvedValue(false);
    const res = await call("DELETE", { targetUrl: URL_OK });
    expect(res._getStatusCode()).toBe(200);
  });
});
