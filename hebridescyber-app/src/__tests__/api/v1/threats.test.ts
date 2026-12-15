// /api/v1/threats (docs/THREAT-WATCH.md §7.1, §7.2): the real API-key and
// scope check (apiAuth.ts, apiKeys.ts) over an in-memory database, so a key
// without threats:read really gets 403 insufficient_scope.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { hashApiKey, mintApiKey } from "@/lib/apiKeys";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";

const { holder } = vi.hoisted(() => ({ holder: { db: null as MemoryDb | null } }));

vi.mock("@/lib/supabaseAdmin", () => {
  const client = new Proxy(
    {},
    {
      get: (_t, prop) => {
        if (prop === "auth") return { getUser: async () => ({ data: { user: null }, error: { message: "no" } }) };
        const c = holder.db!.client as unknown as Record<string | symbol, unknown>;
        return c[prop];
      },
    }
  );
  return { getSupabaseAdmin: () => client, supabaseAdmin: client };
});
vi.mock("@sentry/nextjs", () => ({ captureMessage: vi.fn(), captureException: vi.fn() }));

import listHandler from "@/pages/api/v1/threats/index";
import oneHandler from "@/pages/api/v1/threats/[slug]/index";
import exposuresHandler from "@/pages/api/v1/threats/[slug]/exposures/index";
import patchHandler from "@/pages/api/v1/threats/[slug]/exposures/[id]";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const json = (r: { _getJSONData: () => unknown }) => r._getJSONData() as any;

const OWNER = "11111111-1111-4111-8111-111111111111";
const OTHER = "22222222-2222-4222-8222-222222222222";
const THREAT = "33333333-3333-4333-8333-333333333333";
const EXPOSURE = "44444444-4444-4444-8444-444444444444";
const OTHER_EXPOSURE = "55555555-5555-4555-8555-555555555555";

const readKey = mintApiKey();
const noThreatsKey = mintApiKey();
const writeKey = mintApiKey();
const otherKey = mintApiKey();

function seed(plan = "agency") {
  const exposure = (id: string, owner: string, asset: string) => ({
    id, owner, threat_id: THREAT, asset_id: asset, verdict: "exposed", confidence: "medium", reason: "version_in_range",
    evidence: { source: "web_tech", observed: { product: "Microsoft IIS", version: "10.0" }, ruleId: "r1", catalogueVersion: 1, observedAt: "2026-12-14T00:00:00.000Z" },
    status: "open", check_error: null, assignee: null, patched_at: null,
    first_seen_at: "2026-12-14T00:00:00.000Z", last_checked_at: "2026-12-14T00:00:00.000Z", last_changed_at: "2026-12-14T00:00:00.000Z",
  });
  holder.db = memoryDb({
    api_keys: [
      { id: "k1", owner: OWNER, key_hash: readKey.key_hash, revoked_at: null, scopes: ["threats:read"] },
      { id: "k2", owner: OWNER, key_hash: noThreatsKey.key_hash, revoked_at: null, scopes: ["scans:read", "scans:write", "findings:read"] },
      { id: "k3", owner: OWNER, key_hash: writeKey.key_hash, revoked_at: null, scopes: ["threats:read", "threats:write"] },
      { id: "k4", owner: OTHER, key_hash: otherKey.key_hash, revoked_at: null, scopes: ["threats:read", "threats:write"] },
    ],
    subscriptions: [
      { owner: OWNER, plan, status: "active" },
      { owner: OTHER, plan: "agency", status: "active" },
    ],
    users: [{ id: OWNER, is_admin: false, email: "owner@example.test" }, { id: OTHER, is_admin: false, email: "other@example.test" }],
    threats: [{ id: THREAT, slug: "nemesiis", status: "published", published_at: "2026-12-12T00:00:00.000Z", current_version: 1 }],
    threat_assets: [
      { id: "a1", owner: OWNER, kind: "web_host", asset_key: "shop.example", label: "shop.example" },
      { id: "a2", owner: OTHER, kind: "web_host", asset_key: "other.example", label: "other.example" },
    ],
    threat_exposures: [exposure(EXPOSURE, OWNER, "a1"), exposure(OTHER_EXPOSURE, OTHER, "a2")],
  });
}

function call(handler: (req: NextApiRequest, res: NextApiResponse) => unknown, key: string | null, opts: { method?: RequestMethod; query?: Record<string, string>; body?: unknown } = {}) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({
    method: opts.method ?? "GET",
    query: opts.query ?? {},
    body: opts.body as Record<string, unknown>,
    headers: key ? { authorization: `Bearer ${key}` } : {},
  });
  return Promise.resolve(handler(req, res)).then(() => res);
}

beforeEach(() => {
  process.env.THREAT_WATCH_ENABLED = "true";
  seed();
});
afterEach(() => {
  delete process.env.THREAT_WATCH_ENABLED;
});

describe("/api/v1/threats scopes and gates", () => {
  it("is 404 while Threat Watch is off", async () => {
    delete process.env.THREAT_WATCH_ENABLED;
    const res = await call(listHandler, readKey.plaintext);
    expect(res._getStatusCode()).toBe(404);
  });

  it("answers 401 without a key", async () => {
    const res = await call(listHandler, null);
    expect(res._getStatusCode()).toBe(401);
  });

  it("answers 403 insufficient_scope to a key without threats:read, on every read route", async () => {
    for (const [handler, query] of [
      [listHandler, {}],
      [oneHandler, { slug: "nemesiis" }],
      [exposuresHandler, { slug: "nemesiis" }],
    ] as const) {
      const res = await call(handler, noThreatsKey.plaintext, { query });
      expect(res._getStatusCode()).toBe(403);
      expect(json(res).code).toBe("insufficient_scope");
    }
  });

  it("answers 403 insufficient_scope to a read-only key on PATCH", async () => {
    const res = await call(patchHandler, readKey.plaintext, { method: "PATCH", query: { slug: "nemesiis", id: EXPOSURE }, body: { status: "in_progress" } });
    expect(res._getStatusCode()).toBe(403);
    expect(json(res).code).toBe("insufficient_scope");
  });

  it("is on the Agency plans only", async () => {
    seed("pro");
    const res = await call(listHandler, readKey.plaintext);
    expect(res._getStatusCode()).toBe(403);
    expect(json(res).code).toBe("plan_required");
  });

  it("lists threats for a key with threats:read", async () => {
    const res = await call(listHandler, readKey.plaintext);
    expect(res._getStatusCode()).toBe(200);
    expect(json(res)).toEqual({ threats: [], next_cursor: null });
  });

  it("rejects a bad cursor and limit", async () => {
    expect((await call(listHandler, readKey.plaintext, { query: { cursor: "!!" } }))._getStatusCode()).toBe(400);
    expect((await call(listHandler, readKey.plaintext, { query: { limit: "500" } }))._getStatusCode()).toBe(400);
  });
});

describe("GET /api/v1/threats/{slug}/exposures", () => {
  it("returns only the caller's exposures, in the API's shape", async () => {
    const res = await call(exposuresHandler, readKey.plaintext, { query: { slug: "nemesiis" } });
    expect(res._getStatusCode()).toBe(200);
    const body = json(res);
    expect(body.exposures.map((e: { id: string }) => e.id)).toEqual([EXPOSURE]);
    expect(body.exposures[0]).toMatchObject({ asset: { kind: "web_host", label: "shop.example" }, verdict: "exposed", status: "open", reason: "version_in_range" });
    expect(body.exposures[0].reason_text).toContain("Microsoft IIS 10.0");
    expect(body.next_cursor).toBeNull();
  });

  it("filters by verdict and asset kind", async () => {
    expect(json(await call(exposuresHandler, readKey.plaintext, { query: { slug: "nemesiis", verdict: "not_seen" } })).exposures).toEqual([]);
    expect(json(await call(exposuresHandler, readKey.plaintext, { query: { slug: "nemesiis", asset_kind: "device" } })).exposures).toEqual([]);
    expect((await call(exposuresHandler, readKey.plaintext, { query: { slug: "nemesiis", verdict: "safe" } }))._getStatusCode()).toBe(400);
  });

  it("is 404 for an unknown threat", async () => {
    expect((await call(exposuresHandler, readKey.plaintext, { query: { slug: "nope" } }))._getStatusCode()).toBe(404);
  });
});

describe("PATCH /api/v1/threats/{slug}/exposures/{id}", () => {
  it("moves the status through the state machine, with history and audit", async () => {
    const res = await call(patchHandler, writeKey.plaintext, { method: "PATCH", query: { slug: "nemesiis", id: EXPOSURE }, body: { status: "in_progress" } });
    expect(res._getStatusCode()).toBe(200);
    expect(json(res).exposure.status).toBe("in_progress");
    const db = holder.db!;
    expect(db.rows("threat_exposure_events")).toEqual([expect.objectContaining({ exposure_id: EXPOSURE, kind: "status_changed", from_value: "open", to_value: "in_progress", actor: OWNER })]);
    expect(db.rows("audit_logs")).toEqual([expect.objectContaining({ action: "threat_exposure.status_changed", owner: OWNER, resource_id: EXPOSURE })]);
  });

  it("answers 409 for a move the state machine refuses", async () => {
    holder.db!.rows("threat_exposures")[0].status = "verified_fixed";
    const res = await call(patchHandler, writeKey.plaintext, { method: "PATCH", query: { slug: "nemesiis", id: EXPOSURE }, body: { status: "in_progress" } });
    expect(res._getStatusCode()).toBe(409);
    expect(json(res).code).toBe("invalid_transition");
  });

  it("answers 404, never 403, for another account's exposure", async () => {
    const res = await call(patchHandler, otherKey.plaintext, { method: "PATCH", query: { slug: "nemesiis", id: EXPOSURE }, body: { status: "in_progress" } });
    expect(res._getStatusCode()).toBe(404);
    expect(holder.db!.rows("threat_exposures").find((e) => e.id === EXPOSURE)!.status).toBe("open");
  });

  it("only assigns the owner or a team member", async () => {
    const res = await call(patchHandler, writeKey.plaintext, { method: "PATCH", query: { slug: "nemesiis", id: EXPOSURE }, body: { assignee: OTHER } });
    expect(res._getStatusCode()).toBe(400);
    expect(json(res).code).toBe("invalid_assignee");
    const ok = await call(patchHandler, writeKey.plaintext, { method: "PATCH", query: { slug: "nemesiis", id: EXPOSURE }, body: { assignee: OWNER } });
    expect(ok._getStatusCode()).toBe(200);
    expect(json(ok).exposure.assignee).toBe(OWNER);
  });

  it("rejects an empty or unknown body", async () => {
    expect((await call(patchHandler, writeKey.plaintext, { method: "PATCH", query: { slug: "nemesiis", id: EXPOSURE }, body: {} }))._getStatusCode()).toBe(400);
    expect((await call(patchHandler, writeKey.plaintext, { method: "PATCH", query: { slug: "nemesiis", id: EXPOSURE }, body: { status: "verified_fixed" } }))._getStatusCode()).toBe(400);
  });
});

it("a key's hash is what the lookup matches (sanity)", () => {
  expect(hashApiKey(readKey.plaintext)).toBe(readKey.key_hash);
});
