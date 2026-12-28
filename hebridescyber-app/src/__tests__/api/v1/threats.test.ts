// /api/v1/threats (docs/THREAT-WATCH.md §7.1, §7.2): the real API-key and
// scope check (apiAuth.ts, apiKeys.ts) over an in-memory database, so a key
// without threats:read really gets 403 insufficient_scope.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { hashApiKey, mintApiKey } from "@/lib/apiKeys";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";
import { buildSnapshot, threatDraftSchema } from "@/lib/threatWatch/catalogue";
import { STARTER_THREATS } from "@/lib/threatWatch/starters";
import { allExposuresSchema, errorSchema, exposureListSchema, exposureUpdatedSchema, threatListSchema, threatSchema } from "@/lib/apiContract/schemas";
import { expectContract } from "@/lib/apiContract/testContract";

const { holder, rateMock } = vi.hoisted(() => ({ holder: { db: null as MemoryDb | null }, rateMock: vi.fn() }));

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
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: rateMock }));

import listHandler from "@/pages/api/v1/threats/index";
import oneHandler from "@/pages/api/v1/threats/[slug]/index";
import exposuresHandler from "@/pages/api/v1/threats/[slug]/exposures/index";
import allExposuresHandler from "@/pages/api/v1/threats/exposures/index";
import patchHandler from "@/pages/api/v1/threats/[slug]/exposures/[id]";
import vexHandler from "@/pages/api/v1/threats/[slug]/vex";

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
  rateMock.mockResolvedValue({ allowed: true, retryAfterSeconds: 0 });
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
      [allExposuresHandler, {}],
      [vexHandler, { slug: "nemesiis" }],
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
    expectContract(exposureListSchema, body);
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

describe("GET /api/v1/threats/{slug}/vex", () => {
  it("is a CycloneDX 1.5 document of the caller's assets only", async () => {
    holder.db!.tables.threats[0] = { ...holder.db!.tables.threats[0], name: "NemesIIS", severity: "high", summary: "" };
    holder.db!.tables.threat_cves = [{ threat_id: THREAT, cve_id: "CVE-2026-1111" }];
    const res = await call(vexHandler, readKey.plaintext, { query: { slug: "nemesiis" } });
    expect(res._getStatusCode()).toBe(200);
    expect(String(res.getHeader("Content-Type"))).toContain("application/vnd.cyclonedx+json");
    const bom = JSON.parse(res._getData());
    expect(bom).toMatchObject({ bomFormat: "CycloneDX", specVersion: "1.5" });
    expect(bom.components.map((c: { name: string }) => c.name)).toEqual(["shop.example"]);
    expect(bom.vulnerabilities).toHaveLength(1);
    expect(bom.vulnerabilities[0]).toMatchObject({ id: "CVE-2026-1111", analysis: { state: "exploitable" } });
    expect(JSON.stringify(bom)).not.toContain("other.example");
  });

  it("is 404 for an unknown threat, Agency only, and a failed read is a 500, not an empty document", async () => {
    expect((await call(vexHandler, readKey.plaintext, { query: { slug: "nope" } }))._getStatusCode()).toBe(404);
    expect((await call(vexHandler, readKey.plaintext, { query: { slug: "NOT A SLUG" } }))._getStatusCode()).toBe(404);
    holder.db!.fail({ table: "threat_exposures", op: "select", message: "relation leaked", once: true });
    const failed = await call(vexHandler, readKey.plaintext, { query: { slug: "nemesiis" } });
    expect(failed._getStatusCode()).toBe(500);
    expect(failed._getData()).not.toContain("leaked");
    seed("pro");
    expect(json(await call(vexHandler, readKey.plaintext, { query: { slug: "nemesiis" } })).code).toBe("plan_required");
  });
});

describe("PATCH /api/v1/threats/{slug}/exposures/{id}", () => {
  it("moves the status through the state machine, with history and audit", async () => {
    const res = await call(patchHandler, writeKey.plaintext, { method: "PATCH", query: { slug: "nemesiis", id: EXPOSURE }, body: { status: "in_progress" } });
    expect(res._getStatusCode()).toBe(200);
    expectContract(exposureUpdatedSchema, json(res));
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
    expectContract(errorSchema, json(res));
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

// A published NemesIIS with a real snapshot, so the board and detail routes
// return cards.
function publish() {
  const draft = threatDraftSchema.parse(STARTER_THREATS.find((t) => t.draft.slug === "nemesiis")!.draft);
  const snapshot = buildSnapshot(draft, { version: 1, publishedAt: "2026-12-12T00:00:00.000Z" });
  const db = holder.db!;
  db.rows("threat_versions").push({ threat_id: THREAT, version: 1, snapshot });
  db.rows("threat_cves").push({ threat_id: THREAT, cve_id: snapshot.cves[0] ?? "CVE-2026-0001", kev_date_added: "2026-12-10", kev_ransomware: false, epss: 0.5, epss_percentile: 0.9, public_exploit_seen_at: null, intel_refreshed_at: null });
  db.rows("threat_owner_summaries").push({ owner: OWNER, threat_id: THREAT, exposed: 1, possibly: 0, not_seen: 0, error: 0, fixed: 0, check_failed: 0, updated_at: "2026-12-14T00:00:00.000Z" });
}

describe("GET /api/v1/threats with published threats", () => {
  it("lists them with the caller's counts, filters to what affects them, and pages", async () => {
    publish();
    const res = await call(listHandler, readKey.plaintext);
    expect(res._getStatusCode()).toBe(200);
    expectContract(threatListSchema, json(res));
    const [t] = json(res).threats;
    expect(t).toMatchObject({ slug: "nemesiis", name: "NemesIIS", kev: true, affects_you: true, your_status: { exposed: 1, possibly_exposed: 0, couldnt_check: 0 } });
    expect(json(await call(listHandler, readKey.plaintext, { query: { status: "affects_me" } })).threats).toHaveLength(1);
    expect((await call(listHandler, readKey.plaintext, { query: { status: "everything" } }))._getStatusCode()).toBe(400);

    // Another account sees the threat without counts.
    const theirs = json(await call(listHandler, otherKey.plaintext)).threats[0];
    expect([theirs.your_status, theirs.affects_you]).toEqual([null, false]);
    expect(json(await call(listHandler, otherKey.plaintext, { query: { status: "affects_me" } })).threats).toEqual([]);
  });

  it("pages with an opaque cursor", async () => {
    publish();
    const db = holder.db!;
    const second = "66666666-6666-4666-8666-666666666666";
    db.rows("threats").push({ id: second, slug: "nemesiis-two", status: "published", published_at: "2026-12-11T00:00:00.000Z", current_version: 1 });
    db.rows("threat_versions").push({ ...db.rows("threat_versions")[0], threat_id: second });
    const first = json(await call(listHandler, readKey.plaintext, { query: { limit: "1" } }));
    expect(first.threats).toHaveLength(1);
    expect(first.next_cursor).toEqual(expect.any(String));
    const rest = json(await call(listHandler, readKey.plaintext, { query: { limit: "1", cursor: first.next_cursor } }));
    expect(rest.threats).toHaveLength(1);
    expect(rest.threats[0].slug).not.toBe(first.threats[0].slug);
    expect(rest.next_cursor).toBeNull();
  });

  it("returns one threat's detail, and 404 for an unknown or malformed slug", async () => {
    publish();
    const res = await call(oneHandler, readKey.plaintext, { query: { slug: "nemesiis" } });
    expect(res._getStatusCode()).toBe(200);
    expectContract(threatSchema, json(res));
    const { threat } = json(res);
    expect(threat).toMatchObject({ slug: "nemesiis", affects_you: true });
    expect(threat.cves[0]).toMatchObject({ kev_date_added: "2026-12-10", epss: 0.5, public_exploit: "unknown" });
    expect(threat.guidance).toEqual({ fix: expect.any(Array), after_patch: expect.any(Array) });
    expect(Array.isArray(threat.sources)).toBe(true);
    expect((await call(oneHandler, readKey.plaintext, { query: { slug: "unknown-threat" } }))._getStatusCode()).toBe(404);
    expect((await call(oneHandler, readKey.plaintext, { query: { slug: "Not A Slug" } }))._getStatusCode()).toBe(404);
  });

  it("answers 429 over the rate limit, 503 while the board is paused, and 405 for other methods", async () => {
    rateMock.mockResolvedValue({ allowed: false, retryAfterSeconds: 120 });
    const limited = await call(listHandler, readKey.plaintext);
    expect([limited._getStatusCode(), json(limited).code, limited._getHeaders()["retry-after"]]).toEqual([429, "rate_limited", "120"]);
    rateMock.mockResolvedValue({ allowed: true, retryAfterSeconds: 0 });

    holder.db!.rows("tool_kill_switches").push({ tool_name: "threat_watch.board", disabled: true });
    expect((await call(oneHandler, readKey.plaintext, { query: { slug: "nemesiis" } }))._getStatusCode()).toBe(503);

    const post = await call(listHandler, readKey.plaintext, { method: "POST" });
    expect([post._getStatusCode(), post._getHeaders().allow]).toEqual([405, "GET"]);
  });
});

describe("GET /api/v1/threats/exposures", () => {
  const row = {
    id: EXPOSURE, sort_key: "72", threat_slug: "nemesiis", threat_name: "NemesIIS", threat_severity: "critical", threat_kev: true, threat_epss: "0.5",
    asset_id: "a1", asset_kind: "web_host", asset_label: "shop.example", register_asset_id: null, criticality: "high", environment: null, tags: [{ id: "t1", name: "Finance" }], mitigated: true,
    verdict: "exposed", confidence: "high", reason: "version_in_range", evidence: null, status: "open", check_error: null, assignee: null, priority: 72, priority_reason: "Critical severity",
    due_at: "2026-01-01T00:00:00Z", first_seen_at: "2025-12-18T00:00:00Z", last_checked_at: "2026-12-14T00:00:00Z", last_changed_at: "2026-12-14T00:00:00Z",
  };

  it("takes the page's filters, for the key's own account", async () => {
    let asked: Record<string, unknown> = {};
    holder.db!.functions.threat_exposure_page = (a) => ((asked = a), [row, { ...row, id: OTHER_EXPOSURE, sort_key: "70" }]);
    const res = await call(allExposuresHandler, readKey.plaintext, { query: { status: "mitigated", assignee: "me", kev: "yes", sort: "priority", limit: "1" } });
    expect(res._getStatusCode()).toBe(200);
    expect(asked).toMatchObject({ p_owner: OWNER, p_filters: { status: ["open+mitigated"], assignee: OWNER, kev: true }, p_sort: "priority", p_limit: 2 });
    expectContract(allExposuresSchema, json(res));
    expect(json(res).exposures).toHaveLength(1);
    expect(json(res).exposures[0]).toMatchObject({ id: EXPOSURE, threat: { slug: "nemesiis" }, status: "open", workflow_status: "mitigated", mitigated: true, priority: 72, overdue: true, criticality: "high", tags: ["Finance"] });
    const cursor = json(res).next_cursor as string;
    await call(allExposuresHandler, readKey.plaintext, { query: { cursor } });
    expect(asked).toMatchObject({ p_after: { k: "72", id: EXPOSURE } });
  });

  it("refuses what it doesn't know", async () => {
    for (const query of [{ colour: "red" }, { group: "tag" }, { status: "verified_fixed" }, { limit: "0" }, { cursor: "nope" }, { account: OTHER }] as Record<string, string>[]) {
      const res = await call(allExposuresHandler, readKey.plaintext, { query });
      expect([query, res._getStatusCode()]).toEqual([query, 400]);
    }
    vi.spyOn(console, "error").mockImplementation(() => {});
    holder.db!.fail({ table: "rpc", op: "threat_exposure_page", message: "secret_table broke" });
    const res = await call(allExposuresHandler, readKey.plaintext);
    expect(res._getStatusCode()).toBe(500);
    expect(JSON.stringify(json(res))).not.toContain("secret_table");
  });
});
