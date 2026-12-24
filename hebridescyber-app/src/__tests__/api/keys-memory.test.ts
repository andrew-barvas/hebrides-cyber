// /api/keys over an in-memory database: scopes on create, list and change
// (migration 094, docs/API.md "Scopes"), the allowlist PATCH, and revoke.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";

const { holder, authMock } = vi.hoisted(() => ({ holder: { db: null as MemoryDb | null }, authMock: vi.fn() }));

vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: authMock,
  supabaseAdmin: new Proxy({}, { get: (_t, prop) => (holder.db!.client as unknown as Record<string | symbol, unknown>)[prop] }),
}));
vi.mock("@sentry/nextjs", () => ({ captureMessage: vi.fn(), captureException: vi.fn() }));

import handler from "@/pages/api/keys";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const json = (r: { _getJSONData: () => unknown }) => r._getJSONData() as any;

const OWNER = "11111111-1111-4111-8111-111111111111";
const OTHER = "22222222-2222-4222-8222-222222222222";

beforeEach(() => {
  holder.db = memoryDb({
    api_keys: [
      { id: "k1", owner: OWNER, name: "CI", key_hash: "h1", key_prefix: "hc_live_a", revoked_at: null, created_at: "2026-12-01T00:00:00Z", last_used_at: null, scopes: ["scans:read", "scans:write", "findings:read", "threats:read"] },
      { id: "k-old", owner: OWNER, name: "Old", key_hash: "h2", key_prefix: "hc_live_b", revoked_at: null, created_at: "2026-11-01T00:00:00Z", last_used_at: null },
      { id: "k9", owner: OTHER, name: "Theirs", key_hash: "h9", key_prefix: "hc_live_z", revoked_at: null, created_at: "2026-12-01T00:00:00Z", last_used_at: null, scopes: ["threats:read"] },
    ],
    audit_logs: [],
  });
  authMock.mockResolvedValue({ ownerId: OWNER, via: "session" });
});

async function call(method: RequestMethod, body?: unknown) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body: body as Record<string, unknown> });
  await handler(req, res);
  return res;
}

const audits = () => holder.db!.rows("audit_logs").map((r) => [r.action, r.owner]);

describe("/api/keys scopes", () => {
  it("lists the caller's keys with their scopes, defaulting a key from before scopes, never the hash", async () => {
    const res = await call("GET");
    const keys = json(res).keys as Array<Record<string, unknown>>;
    expect(keys.map((k) => k.id).sort()).toEqual(["k-old", "k1"]);
    expect(keys.find((k) => k.id === "k-old")!.scopes).toEqual(["scans:read", "scans:write", "findings:read", "threats:read"]);
    expect(JSON.stringify(keys)).not.toContain("h1");
  });

  it("creates a key with the default scopes, or the ones chosen", async () => {
    const plain = await call("POST", { name: "Default" });
    expect(plain._getStatusCode()).toBe(201);
    expect(json(plain).scopes).toEqual(["scans:read", "scans:write", "findings:read", "threats:read"]);
    expect(json(plain).key).toMatch(/^hc_live_/);

    const chosen = await call("POST", { name: "Threats bot", scopes: ["threats:write", "threats:read", "threats:read"] });
    expect(json(chosen).scopes).toEqual(["threats:read", "threats:write"]);
    expect(holder.db!.rows("api_keys").find((k) => k.name === "Threats bot")!.scopes).toEqual(["threats:read", "threats:write"]);
    expect(audits()).toEqual([["api_key.created", OWNER], ["api_key.created", OWNER]]);

    expect((await call("POST", { name: "None", scopes: [] }))._getStatusCode()).toBe(400);
    expect((await call("POST", { name: "Bad", scopes: ["admin"] }))._getStatusCode()).toBe(400);
  });

  it("changes a key's scopes and audits from and to", async () => {
    const res = await call("PATCH", { id: "k1", scopes: ["threats:read"] });
    expect(json(res)).toEqual({ id: "k1", scopes: ["threats:read"] });
    expect(holder.db!.rows("api_keys").find((k) => k.id === "k1")!.scopes).toEqual(["threats:read"]);
    expect(holder.db!.rows("audit_logs")[0]).toMatchObject({ action: "api_key.scopes_changed", owner: OWNER, metadata: { from: ["scans:read", "scans:write", "findings:read", "threats:read"], to: ["threats:read"] } });
  });

  it("won't change another account's key, and answers 503 before the migration", async () => {
    expect((await call("PATCH", { id: "k9", scopes: ["scans:read"] }))._getStatusCode()).toBe(404);
    expect(holder.db!.rows("api_keys").find((k) => k.id === "k9")!.scopes).toEqual(["threats:read"]);
    holder.db!.fail({ table: "api_keys", op: "select", message: 'column "scopes" does not exist', code: "42703" });
    expect((await call("PATCH", { id: "k1", scopes: ["scans:read"] }))._getStatusCode()).toBe(503);
  });
});

describe("/api/keys allowlist, revoke and access", () => {
  it("sets an allowlist on the caller's key, refuses a bad entry and another account's key", async () => {
    const ok = await call("PATCH", { id: "k1", allowed_cidrs: ["203.0.113.0/24"] });
    expect(json(ok)).toEqual({ id: "k1", allowed_cidrs: ["203.0.113.0/24"] });
    expect((await call("PATCH", { id: "k1", allowed_cidrs: ["not an address"] }))._getStatusCode()).toBe(400);
    expect((await call("PATCH", { id: "k9", allowed_cidrs: [] }))._getStatusCode()).toBe(404);
  });

  it("revokes a key and audits it with the account", async () => {
    expect((await call("DELETE", { id: "k1" }))._getStatusCode()).toBe(200);
    expect(holder.db!.rows("api_keys").find((k) => k.id === "k1")!.revoked_at).toEqual(expect.any(String));
    expect(audits()).toEqual([["api_key.revoked", OWNER]]);
  });

  it("needs a session", async () => {
    authMock.mockResolvedValue(null);
    expect((await call("GET"))._getStatusCode()).toBe(401);
    authMock.mockResolvedValue({ ownerId: OWNER, via: "key" });
    expect((await call("GET"))._getStatusCode()).toBe(403);
    authMock.mockResolvedValue({ ownerId: OWNER, via: "session" });
    expect((await call("PUT"))._getStatusCode()).toBe(405);
  });
});
