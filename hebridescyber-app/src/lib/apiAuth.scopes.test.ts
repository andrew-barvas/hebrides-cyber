// authenticateApiScope / authenticateApiRequest with key scopes (§7.1).
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { hashApiKey, mintApiKey } from "./apiKeys";

const { state, getUserMock } = vi.hoisted(() => ({ state: { row: null as Record<string, unknown> | null }, getUserMock: vi.fn() }));

function builder() {
  const b: Record<string, unknown> = {
    select: () => b,
    update: () => b,
    eq: () => b,
    maybeSingle: () => Promise.resolve({ data: state.row, error: null }),
    then: (ok?: (v: unknown) => unknown, bad?: (e: unknown) => unknown) => Promise.resolve({ data: null, error: null }).then(ok, bad),
  };
  return b;
}

vi.mock("./supabaseAdmin", () => {
  const client = { from: () => builder(), auth: { getUser: getUserMock } };
  return { getSupabaseAdmin: () => client, supabaseAdmin: client };
});

import { authenticateApiRequest, authenticateApiScope, respondAuthFailure } from "./apiAuth";

const { plaintext: KEY } = mintApiKey();
const req = (token: string) => createMocks<NextApiRequest, NextApiResponse>({ headers: { authorization: `Bearer ${token}` } }).req;
const row = (scopes?: string[]) => ({ id: "k1", owner: "owner-1", key_hash: hashApiKey(KEY), revoked_at: null, ...(scopes ? { scopes } : {}) });

beforeEach(() => {
  state.row = null;
  getUserMock.mockReset();
});

describe("API key scopes", () => {
  it("answers 403 insufficient_scope to a real key without the scope", async () => {
    state.row = row(["scans:read", "scans:write", "findings:read"]);
    const auth = await authenticateApiScope(req(KEY), "threats:read");
    expect(auth).toEqual({ ok: false, status: 403, code: "insufficient_scope", scope: "threats:read" });
    const { res } = createMocks<NextApiRequest, NextApiResponse>();
    if (!auth.ok) respondAuthFailure(res, auth);
    expect(res._getStatusCode()).toBe(403);
    expect(res._getJSONData()).toMatchObject({ code: "insufficient_scope" });
  });

  it("lets a key with the scope through, carrying its scopes", async () => {
    state.row = row(["threats:read"]);
    expect(await authenticateApiScope(req(KEY), "threats:read")).toEqual({ ok: true, caller: { ownerId: "owner-1", via: "key", scopes: ["threats:read"] } });
  });

  it("keeps keys made before scopes working as before (the defaults)", async () => {
    state.row = row();
    expect(await authenticateApiRequest(req(KEY))).toMatchObject({ ownerId: "owner-1", via: "key" });
    expect((await authenticateApiScope(req(KEY), "threats:read")).ok).toBe(true);
    expect((await authenticateApiScope(req(KEY), "threats:write")).ok).toBe(false);
  });

  it("shuts a narrowed key out of routes that predate scopes", async () => {
    state.row = row(["threats:read"]);
    expect(await authenticateApiRequest(req(KEY))).toBeNull();
  });

  it("never scope-limits a session, and an unknown key is 401", async () => {
    getUserMock.mockResolvedValue({ data: { user: { id: "user-1" } }, error: null });
    expect(await authenticateApiScope(req("a.jwt.token"), "threats:write")).toEqual({ ok: true, caller: { ownerId: "user-1", via: "session" } });
    state.row = null;
    expect(await authenticateApiScope(req(KEY), "threats:read")).toEqual({ ok: false, status: 401 });
  });
});
