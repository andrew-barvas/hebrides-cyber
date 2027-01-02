import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const { authMock, validatePagerDutyKeyMock, validateOpsgenieKeyMock, upsertMock, open, close, limit, stored, updates } = vi.hoisted(() => ({
  authMock: vi.fn(),
  validatePagerDutyKeyMock: vi.fn(),
  validateOpsgenieKeyMock: vi.fn(),
  upsertMock: vi.fn(),
  open: vi.fn(),
  close: vi.fn(),
  limit: vi.fn(),
  stored: { row: null as unknown },
  updates: [] as Array<Record<string, unknown>>,
}));

vi.mock("@/lib/oncallIntegrations", () => ({
  validatePagerDutyKey: validatePagerDutyKeyMock,
  validateOpsgenieKey: validateOpsgenieKeyMock,
  createPagerDutyIncident: open,
  createOpsgenieAlert: open,
  resolvePagerDutyIncident: close,
  resolveOpsgenieAlert: close,
}));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: limit }));
vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: authMock,
  supabaseAdmin: {
    from: () => {
      const b: Record<string, unknown> = {};
      b.upsert = (row: unknown, opts: unknown) => upsertMock(row, opts);
      b.delete = () => b;
      b.eq = () => b;
      b.select = () => b;
      b.update = (patch: Record<string, unknown>) => (updates.push(patch), b);
      b.maybeSingle = async () => ({ data: stored.row, error: null });
      b.then = (resolve: (v: unknown) => void) => resolve({ error: null });
      return b;
    },
  },
}));

import handler from "@/pages/api/account/oncall-integration";
import { decryptSecret, isEncryptedSecret } from "@/lib/credentialEncryption";

const TEST_KEY = Buffer.alloc(32, 7).toString("base64");

function call(method: string, body?: unknown) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method: method as "POST", body: body as Record<string, unknown> });
  return handler(req, res).then(() => res);
}

describe("POST /api/account/oncall-integration — keys stored encrypted", () => {
  const original = process.env.CREDENTIALS_ENC_KEY;
  beforeEach(() => {
    process.env.CREDENTIALS_ENC_KEY = TEST_KEY;
    authMock.mockReset().mockResolvedValue({ ownerId: "owner-1", via: "session" });
    validatePagerDutyKeyMock.mockReset().mockResolvedValue({ ok: true });
    validateOpsgenieKeyMock.mockReset().mockResolvedValue({ ok: true });
    upsertMock.mockReset().mockResolvedValue({ error: null });
  });
  afterEach(() => {
    if (original === undefined) delete process.env.CREDENTIALS_ENC_KEY;
    else process.env.CREDENTIALS_ENC_KEY = original;
  });

  it("encrypts the PagerDuty routing key before saving it", async () => {
    const res = await call("POST", { provider: "pagerduty", routingKey: "pd-PLAIN" });
    expect(res._getStatusCode()).toBe(200);
    const [row] = upsertMock.mock.calls[0] as [Record<string, string>];
    expect(row).toMatchObject({ owner: "owner-1", provider: "pagerduty" });
    expect(isEncryptedSecret(row.pagerduty_routing_key)).toBe(true);
    expect(decryptSecret(row.pagerduty_routing_key)).toBe("pd-PLAIN");
    expect(JSON.stringify(row)).not.toContain("pd-PLAIN");
  });

  it("encrypts the Opsgenie API key and keeps the region readable", async () => {
    const res = await call("POST", { provider: "opsgenie", apiKey: "og-PLAIN", region: "eu" });
    expect(res._getStatusCode()).toBe(200);
    const [row] = upsertMock.mock.calls[0] as [Record<string, string>];
    expect(row.region).toBe("eu");
    expect(decryptSecret(row.opsgenie_api_key)).toBe("og-PLAIN");
    expect(JSON.stringify(row)).not.toContain("og-PLAIN");
  });

  it.each([
    { provider: "pagerduty", routingKey: "k" },
    { provider: "opsgenie", apiKey: "k", region: "us" },
  ])("503s with nothing saved, and without contacting $provider, when no key is configured", async (body) => {
    delete process.env.CREDENTIALS_ENC_KEY;
    const res = await call("POST", body);
    expect(res._getStatusCode()).toBe(503);
    expect(validatePagerDutyKeyMock).not.toHaveBeenCalled();
    expect(validateOpsgenieKeyMock).not.toHaveBeenCalled();
    expect(upsertMock).not.toHaveBeenCalled();
  });

  it("still lets a customer disconnect with no key configured", async () => {
    delete process.env.CREDENTIALS_ENC_KEY;
    expect((await call("DELETE", { provider: "pagerduty" }))._getStatusCode()).toBe(200);
  });

  it("refuses API-key callers", async () => {
    authMock.mockResolvedValue({ ownerId: "owner-1", via: "api_key" });
    expect((await call("POST", { provider: "pagerduty", routingKey: "k" }))._getStatusCode()).toBe(403);
  });
});

describe("PATCH /api/account/oncall-integration: send a test", () => {
  beforeEach(() => {
    authMock.mockReset().mockResolvedValue({ ownerId: "owner-1", via: "session" });
    open.mockReset().mockResolvedValue({ ok: true });
    close.mockReset().mockResolvedValue(true);
    limit.mockReset().mockResolvedValue({ allowed: true });
    stored.row = { id: "c1", provider: "pagerduty", pagerduty_routing_key: "rk", opsgenie_api_key: null, region: null, failing_since: "2026-12-31T10:00:00Z" };
    updates.length = 0;
  });
  const test = () => call("PATCH", { provider: "pagerduty", test: true });

  it("opens a page, closes the same one, and clears the trouble", async () => {
    const res = await test();
    expect(res._getJSONData()).toEqual({ ok: true, closed: true });
    expect(open).toHaveBeenCalledWith("rk", expect.objectContaining({ summary: expect.stringContaining("nothing is wrong"), severity: "low" }));
    expect(close).toHaveBeenCalledWith("rk", (open.mock.calls as unknown as Array<[string, { dedupKey: string }]>)[0][1].dedupKey);
    expect(updates).toEqual([{ last_error: null, failing_since: null }]);
  });

  it("says when it isn't accepted, and keeps when the trouble began", async () => {
    open.mockResolvedValue({ ok: false, error: "PagerDuty 400" });
    const res = await test();
    expect(res._getStatusCode()).toBe(400);
    expect((res._getJSONData() as { error: string }).error).toBe("PagerDuty didn't accept the test: PagerDuty 400");
    expect(updates).toEqual([{ last_error: "PagerDuty 400", failing_since: "2026-12-31T10:00:00Z" }]);
    expect(close).not.toHaveBeenCalled();
  });

  it("says when the page opened but wouldn't close", async () => {
    close.mockResolvedValue(false);
    expect((await test())._getJSONData()).toEqual({ ok: true, closed: false });
  });

  it("contacts nobody when nothing is connected, the key can't be read, or there were too many tests", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    stored.row = { ...(stored.row as object), pagerduty_routing_key: "enc:v1:bad:bad:bad" };
    expect((await test())._getStatusCode()).toBe(409);
    stored.row = null;
    expect((await test())._getStatusCode()).toBe(404);
    limit.mockResolvedValue({ allowed: false, retryAfterSeconds: 60 });
    expect((await test())._getStatusCode()).toBe(429);
    expect(open).not.toHaveBeenCalled();
  });
});
