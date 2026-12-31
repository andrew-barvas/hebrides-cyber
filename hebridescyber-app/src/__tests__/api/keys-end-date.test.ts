// End dates on API keys (/api/keys): set when a key is made, or changed while it still works.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const { auth, audit } = vi.hoisted(() => ({ auth: vi.fn(), audit: vi.fn() }));
type Row = Record<string, unknown>;
let rows: Row[] = [];
let inserted: Row | null = null;
let update: { values: Row; filters: string[] } | null = null;
let updateResult: { data: unknown; error: { code?: string; message: string } | null } = { data: { id: "k1" }, error: null };
let insertError: { code?: string; message: string } | null = null;

vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: auth,
  supabaseAdmin: {
    from: () => {
      const filters: string[] = [];
      let made = false;
      const b: Record<string, unknown> = {
        select: () => b,
        order: () => b,
        limit: () => b,
        eq: (c: string, v: unknown) => (filters.push(`eq:${c}=${v}`), b),
        is: (c: string, v: unknown) => (filters.push(`is:${c}=${v}`), b),
        or: (f: string) => (filters.push(`or:${f}`), b),
        update: (values: Row) => ((update = { values, filters }), b),
        insert: (values: Row) => ((inserted = values), (made = true), b),
        single: async () => (insertError ? { data: null, error: insertError } : { data: { id: "new", name: inserted?.name, key_prefix: "hc_live_x", created_at: "2027-01-01" }, error: null }),
        maybeSingle: async () => updateResult,
        then: (ok: (v: unknown) => unknown) => Promise.resolve({ data: made ? null : rows, error: null }).then(ok),
      };
      return b;
    },
  },
}));
vi.mock("@/lib/audit", () => ({ logAuditEvent: audit }));

import handler from "@/pages/api/keys";

async function call(method: RequestMethod, body?: Row) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body });
  await handler(req, res);
  return { status: res._getStatusCode(), body: res._getJSONData() as { error?: string; expires_at?: string | null; keys: Row[] } };
}
const daysAhead = (iso: unknown) => (Date.parse(String(iso)) - Date.now()) / 86_400_000;

beforeEach(() => {
  auth.mockReset().mockResolvedValue({ ownerId: "owner-1", via: "session" });
  audit.mockReset();
  rows = [];
  inserted = update = insertError = null;
  updateResult = { data: { id: "k1" }, error: null };
});

describe("making a key", () => {
  it("gives it the end date asked for, and says so", async () => {
    const res = await call("POST", { name: "Build", expires_in_days: 90 });
    expect(res.status).toBe(201);
    expect(daysAhead(inserted?.expires_at)).toBeCloseTo(90, 2);
    expect(res.body.expires_at).toBe(inserted?.expires_at);
    expect(audit).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "api_key.created", metadata: expect.objectContaining({ expires_at: inserted?.expires_at }) }));
  });

  it("has none unless one is asked for, and then writes nothing new", async () => {
    for (const body of [{ name: "Build" }, { name: "Build", expires_in_days: null }]) {
      const res = await call("POST", body);
      expect(res.status).toBe(201);
      expect(res.body.expires_at).toBeNull();
      expect(inserted).not.toHaveProperty("expires_at");
    }
  });

  it("refuses any other length", async () => {
    for (const expires_in_days of [0, -1, 31, 3650, "90"]) expect((await call("POST", { name: "Build", expires_in_days })).status).toBe(400);
    expect(inserted).toBeNull();
  });

  it("never makes a key without its end date when the database can't hold one", async () => {
    insertError = { code: "PGRST204", message: "column not found" };
    expect((await call("POST", { name: "Build", expires_in_days: 90 })).status).toBe(503);
  });

  it("doesn't count ended keys towards the limit", async () => {
    rows = Array.from({ length: 20 }, (_, i) => ({ id: `k${i}`, expires_at: i === 0 ? "2020-01-01T00:00:00Z" : null }));
    expect((await call("POST", { name: "Build" })).status).toBe(201);
    rows[0].expires_at = null;
    expect((await call("POST", { name: "Build" })).status).toBe(400);
  });
});

describe("changing a key's end date", () => {
  it("counts from today, on the caller's own working key, and is written about afresh", async () => {
    const res = await call("PATCH", { id: "k1", expires_in_days: 30 });
    expect(res.status).toBe(200);
    expect(daysAhead(res.body.expires_at)).toBeCloseTo(30, 2);
    expect(update?.values).toEqual({ expires_at: res.body.expires_at, expiry_notice: null });
    expect(update?.filters.slice(0, 3)).toEqual(["eq:id=k1", "eq:owner=owner-1", "is:revoked_at=null"]);
    // A key that has ended stays ended.
    expect(update?.filters[3]).toMatch(/^or:expires_at\.is\.null,expires_at\.gt\.\d{4}-/);
    expect(audit).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "api_key.end_date_changed", metadata: { expires_at: res.body.expires_at } }));
  });

  it("can take it away", async () => {
    expect((await call("PATCH", { id: "k1", expires_in_days: null })).body.expires_at).toBeNull();
    expect(update?.values).toEqual({ expires_at: null, expiry_notice: null });
  });

  it("refuses an ended or unknown key, a made-up length, and an API key as the caller", async () => {
    updateResult = { data: null, error: null };
    const gone = await call("PATCH", { id: "k1", expires_in_days: 30 });
    expect([gone.status, gone.body.error]).toEqual([404, "Key not found, or it has already ended. Make a new key instead."]);
    expect(audit).not.toHaveBeenCalled();
    update = null;
    expect((await call("PATCH", { id: "k1", expires_in_days: 7 })).status).toBe(400);
    auth.mockResolvedValue({ ownerId: "owner-1", via: "key" });
    expect((await call("PATCH", { id: "k1", expires_in_days: null })).status).toBe(403);
    expect(update).toBeNull();
  });
});

it("lists each key's end date, or none on a database without them", async () => {
  const key = { id: "k1", name: "CI", key_prefix: "p", last_used_at: null, revoked_at: null, created_at: "2027-01-01" };
  rows = [{ ...key, expires_at: "2027-02-01T00:00:00Z" }, key];
  expect((await call("GET")).body.keys.map((k: Row) => k.expires_at)).toEqual(["2027-02-01T00:00:00Z", null]);
});
