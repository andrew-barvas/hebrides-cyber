import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const { authenticateApiRequestMock } = vi.hoisted(() => ({
  authenticateApiRequestMock: vi.fn(),
}));

// 32 bytes, base64 — a throwaway test key, not a real secret.
const TEST_KEY = Buffer.alloc(32, 7).toString("base64");
let upserts: Array<Record<string, unknown>> = [];

type QueueMap = Record<string, unknown[]>;
let queues: QueueMap = {};

function makeBuilder(table: string) {
  const next = () => Promise.resolve(queues[table]?.shift() ?? { data: null, error: null });
  const builder: Record<string, unknown> = {
    select: () => builder,
    eq: () => builder,
    delete: () => builder,
    upsert: (row: Record<string, unknown>) => {
      upserts.push(row);
      return next();
    },
    maybeSingle: next,
    then: (resolve: (v: unknown) => void) => next().then(resolve),
  };
  return builder;
}

vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: authenticateApiRequestMock,
  supabaseAdmin: { from: (table: string) => makeBuilder(table) },
}));

const { verifiedMock, limitMock } = vi.hoisted(() => ({ verifiedMock: vi.fn(), limitMock: vi.fn() }));
vi.mock("@/lib/ownership", () => ({ isDomainVerified: verifiedMock }));
vi.mock("@/lib/assetRegister/ownershipStore", () => ({ refusalText: async (_db: unknown, _owner: string, _url: string, text: string) => text }));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: limitMock }));

import handler from "@/pages/api/account/target-auth";
import { decryptSecret } from "@/lib/credentialEncryption";

const TARGET_ID = "11111111-1111-1111-1111-111111111111";
const OWNER_ID = "22222222-2222-2222-2222-222222222222";

function mockReqRes(method: RequestMethod, body: Record<string, unknown> = {}) {
  return createMocks<NextApiRequest, NextApiResponse>({ method, body });
}

describe("POST/DELETE /api/account/target-auth — E-02 plan gate", () => {
  beforeEach(() => {
    process.env.CREDENTIALS_ENC_KEY = TEST_KEY;
    upserts = [];
    queues = {};
    authenticateApiRequestMock.mockReset().mockResolvedValue({ ownerId: OWNER_ID, via: "session" });
  });

  it("rejects a POST (new credential) from a non-Agency plan with 403, before writing anything", async () => {
    queues.monitored_targets = [{ data: { id: TARGET_ID, owner: OWNER_ID }, error: null }];
    queues.subscriptions = [{ data: { plan: "pro", status: "active" }, error: null }];

    const { req, res } = mockReqRes("POST", { monitoredTargetId: TARGET_ID, authType: "cookie", cookieValue: "abc" });
    await handler(req, res);

    expect(res._getStatusCode()).toBe(403);
    expect(JSON.parse(res._getData()).error).toMatch(/Agency/);
  });

  it("rejects a POST from a past-due Agency subscription", async () => {
    queues.monitored_targets = [{ data: { id: TARGET_ID, owner: OWNER_ID }, error: null }];
    queues.subscriptions = [{ data: { plan: "agency", status: "past_due" }, error: null }];

    const { req, res } = mockReqRes("POST", { monitoredTargetId: TARGET_ID, authType: "cookie", cookieValue: "abc" });
    await handler(req, res);

    expect(res._getStatusCode()).toBe(403);
  });

  it("allows a POST from an Agency plan", async () => {
    queues.monitored_targets = [{ data: { id: TARGET_ID, owner: OWNER_ID }, error: null }];
    queues.subscriptions = [{ data: { plan: "agency", status: "active" }, error: null }];
    queues.target_auth_credentials = [{ data: null, error: null }];

    const { req, res } = mockReqRes("POST", { monitoredTargetId: TARGET_ID, authType: "cookie", cookieValue: "abc" });
    await handler(req, res);

    expect(res._getStatusCode()).toBe(200);
  });

  it("stores the cookie and the Basic Auth password encrypted, never as plaintext", async () => {
    queues.monitored_targets = [
      { data: { id: TARGET_ID, owner: OWNER_ID }, error: null },
      { data: { id: TARGET_ID, owner: OWNER_ID }, error: null },
    ];
    queues.subscriptions = [
      { data: { plan: "agency", status: "active" }, error: null },
      { data: { plan: "agency", status: "active" }, error: null },
    ];

    const a = mockReqRes("POST", { monitoredTargetId: TARGET_ID, authType: "cookie", cookieValue: "session=hunter2" });
    await handler(a.req, a.res);
    const b = mockReqRes("POST", { monitoredTargetId: TARGET_ID, authType: "basic", username: "svc", password: "s3cret-pw" });
    await handler(b.req, b.res);

    expect(a.res._getStatusCode()).toBe(200);
    expect(b.res._getStatusCode()).toBe(200);
    expect(decryptSecret(upserts[0].cookie_value as string)).toBe("session=hunter2");
    expect(upserts[1].basic_username).toBe("svc");
    expect(decryptSecret(upserts[1].basic_password as string)).toBe("s3cret-pw");
    expect(JSON.stringify(upserts)).not.toMatch(/hunter2|s3cret-pw/);
  });

  it("503s with nothing written when no encryption key is configured", async () => {
    delete process.env.CREDENTIALS_ENC_KEY;
    queues.monitored_targets = [{ data: { id: TARGET_ID, owner: OWNER_ID }, error: null }];
    queues.subscriptions = [{ data: { plan: "agency", status: "active" }, error: null }];

    const { req, res } = mockReqRes("POST", { monitoredTargetId: TARGET_ID, authType: "cookie", cookieValue: "abc" });
    await handler(req, res);

    expect(res._getStatusCode()).toBe(503);
    expect(upserts).toHaveLength(0);
  });

  it("allows DELETE regardless of plan, so a downgraded account can still remove its credential", async () => {
    queues.monitored_targets = [{ data: { id: TARGET_ID, owner: OWNER_ID }, error: null }];
    queues.target_auth_credentials = [{ data: null, error: null }];

    const { req, res } = mockReqRes("DELETE", { monitoredTargetId: TARGET_ID });
    await handler(req, res);

    expect(res._getStatusCode()).toBe(200);
    // The plan gate only runs on POST — no subscriptions queue entry was
    // even needed for this DELETE to succeed.
  });

  it("still 403s a non-owner regardless of plan (ownership check runs before the gate)", async () => {
    queues.monitored_targets = [{ data: { id: TARGET_ID, owner: "someone-else" }, error: null }];

    const { req, res } = mockReqRes("POST", { monitoredTargetId: TARGET_ID, authType: "cookie", cookieValue: "abc" });
    await handler(req, res);

    expect(res._getStatusCode()).toBe(403);
    expect(JSON.parse(res._getData()).error).toBe("Forbidden");
  });
});

describe("saving a token or OAuth2 details", () => {
  const fetchMock = vi.fn();
  const jwt = (exp: number) => `h.${Buffer.from(JSON.stringify({ exp })).toString("base64url")}.s`;
  const OAUTH = { authType: "oauth2", tokenUrl: "https://login.example.com/token", clientId: "scanner", clientSecret: "TOPSECRET", scope: "read" };

  beforeEach(() => {
    process.env.CREDENTIALS_ENC_KEY = TEST_KEY;
    upserts = [];
    authenticateApiRequestMock.mockReset().mockResolvedValue({ ownerId: OWNER_ID, via: "session" });
    verifiedMock.mockReset().mockResolvedValue(true);
    limitMock.mockReset().mockResolvedValue({ allowed: true });
    fetchMock.mockReset().mockResolvedValue(new Response(JSON.stringify({ access_token: "THE-TOKEN" }), { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);
  });
  afterEach(() => vi.unstubAllGlobals());

  async function save(body: Record<string, unknown>, { site = "https://api.example.com", plan = "agency" } = {}) {
    queues = {
      monitored_targets: [{ data: { id: TARGET_ID, owner: OWNER_ID, target_url: site }, error: null }],
      subscriptions: [{ data: { plan, status: "active" }, error: null }],
    };
    const { req, res } = mockReqRes("POST", { monitoredTargetId: TARGET_ID, ...body });
    await handler(req, res);
    return { status: res._getStatusCode(), body: res._getData() as string };
  }

  it("stores a token sealed, with the day it ends, and nothing of the sign-in before it", async () => {
    const exp = Math.floor(Date.now() / 1000) + 86400;
    expect((await save({ authType: "bearer", token: ` Bearer ${jwt(exp)} ` })).status).toBe(200);
    expect(upserts[0]).toMatchObject({ auth_type: "bearer", header_name: null, token_expires_at: new Date(exp * 1000).toISOString(), cookie_value: null, basic_password: null, totp_secret: null, oauth_client_secret: null });
    expect(decryptSecret(upserts[0].token_value as string)).toBe(jwt(exp));
    expect(JSON.stringify(upserts)).not.toContain(jwt(exp));
  });

  it("keeps the header a key goes in, but treats Authorization as the usual one", async () => {
    await save({ authType: "bearer", token: "k1", headerName: "X-API-Key" });
    await save({ authType: "bearer", token: "k1", headerName: "authorization" });
    expect(upserts.map((u) => u.header_name)).toEqual(["X-API-Key", null]);
  });

  it.each([
    ["a header that steers the connection", { authType: "bearer", token: "k", headerName: "Host" }],
    ["a token with a line break", { authType: "bearer", token: "a\r\nX: y" }],
    ["a token that has run out", { authType: "bearer", token: jwt(1000) }],
    ["an unencrypted token address", { ...OAUTH, tokenUrl: "http://login.example.com/token" }],
    ["a password in the token address", { ...OAUTH, tokenUrl: "https://a:b@login.example.com/token" }],
  ])("refuses %s", async (_what, body) => {
    expect((await save(body)).status).toBe(400);
    expect(upserts).toEqual([]);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("saves OAuth2 details only once they have worked, and never the token they gave", async () => {
    expect((await save(OAUTH)).status).toBe(200);
    expect(upserts[0]).toMatchObject({ auth_type: "oauth2", oauth_token_url: OAUTH.tokenUrl, oauth_client_id: "scanner", oauth_scope: "read", oauth_audience: null, oauth_client_auth: "basic", token_value: null });
    expect(decryptSecret(upserts[0].oauth_client_secret as string)).toBe("TOPSECRET");
    expect(JSON.stringify(upserts)).not.toMatch(/TOPSECRET|THE-TOKEN/);

    upserts = [];
    fetchMock.mockResolvedValue(new Response(JSON.stringify({ error: "invalid_client", error_description: "TOPSECRET is wrong" }), { status: 401 }));
    const refused = await save(OAUTH);
    expect(refused.status).toBe(422);
    expect(refused.body).toMatch(/Nothing was saved.*client ID or secret/);
    expect(refused.body).not.toContain("TOPSECRET");
    expect(upserts).toEqual([]);
  });

  it.each([["bearer", { authType: "bearer", token: "k" }], ["oauth2", OAUTH]])("needs a proved, https site and the Agency plan (%s)", async (_kind, body) => {
    expect((await save(body, { site: "http://api.example.com" })).status).toBe(400);
    expect((await save(body, { plan: "pro" })).status).toBe(403);
    verifiedMock.mockResolvedValue(false);
    expect((await save(body)).status).toBe(403);
    expect(upserts).toEqual([]);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("limits how often a token service is tried", async () => {
    limitMock.mockResolvedValue({ allowed: false, retryAfterSeconds: 60 });
    expect((await save(OAUTH)).status).toBe(429);
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
