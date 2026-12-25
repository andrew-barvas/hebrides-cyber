// POST /api/account/two-factor: the browser says what changed, and Supabase's
// own list of the person's authenticators decides whether it is recorded.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const { authMock, listMock, auditMock, limitMock } = vi.hoisted(() => ({ authMock: vi.fn(), listMock: vi.fn(), auditMock: vi.fn(), limitMock: vi.fn() }));
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: authMock, supabaseAdmin: { auth: { admin: { mfa: { listFactors: listMock } } } } }));
vi.mock("@/lib/audit", () => ({ logAuditEvent: auditMock }));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: limitMock }));
vi.mock("@sentry/nextjs", () => ({ captureMessage: vi.fn(), captureException: vi.fn() }));
import handler from "@/pages/api/account/two-factor";

const ME = "11111111-1111-4111-8111-111111111111";
const FACTOR = "44444444-4444-4444-8444-444444444444";
const factors = (...status: string[]) => listMock.mockResolvedValue({ data: { factors: status.map((s, i) => ({ id: i === 0 ? FACTOR : `other-${i}`, status: s })) }, error: null });
async function call(body: unknown, method: "POST" | "GET" = "POST") {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body: body as Record<string, unknown> });
  await handler(req, res);
  return res._getStatusCode();
}

beforeEach(() => {
  vi.clearAllMocks();
  authMock.mockResolvedValue({ ownerId: ME, via: "session" });
  limitMock.mockResolvedValue({ allowed: true });
});

describe("POST /api/account/two-factor", () => {
  it("records an authenticator Supabase says is working", async () => {
    factors("verified", "unverified");
    expect(await call({ change: "enabled", factorId: FACTOR })).toBe(200);
    expect(listMock).toHaveBeenCalledWith({ userId: ME });
    expect(auditMock.mock.calls[0][1]).toEqual({ actorId: ME, ownerId: ME, action: "two_factor.enabled", resourceType: "user", resourceId: ME, metadata: { authenticators: 1 } });
  });

  it("records a removal once the authenticator is gone, and how many are left", async () => {
    listMock.mockResolvedValue({ data: { factors: [] }, error: null });
    expect(await call({ change: "removed", factorId: FACTOR })).toBe(200);
    expect(auditMock.mock.calls[0][1]).toMatchObject({ action: "two_factor.removed", metadata: { authenticators: 0 } });
  });

  it("records nothing that isn't so", async () => {
    factors("unverified");
    expect(await call({ change: "enabled", factorId: FACTOR })).toBe(409);
    factors("verified");
    expect(await call({ change: "removed", factorId: FACTOR })).toBe(409);
    expect(auditMock).not.toHaveBeenCalled();
  });

  it("refuses anything else", async () => {
    expect(await call({}, "GET")).toBe(405);
    expect(await call({ change: "off", factorId: FACTOR })).toBe(400);
    limitMock.mockResolvedValue({ allowed: false, retryAfterSeconds: 9 });
    expect(await call({ change: "removed", factorId: FACTOR })).toBe(429);
    limitMock.mockResolvedValue({ allowed: true });
    listMock.mockResolvedValue({ data: null, error: { message: "down" } });
    expect(await call({ change: "removed", factorId: FACTOR })).toBe(500);
    authMock.mockResolvedValue({ ownerId: ME, via: "key" });
    expect(await call({ change: "removed", factorId: FACTOR })).toBe(403);
    authMock.mockResolvedValue(null);
    expect(await call({ change: "removed", factorId: FACTOR })).toBe(401);
  });
});
