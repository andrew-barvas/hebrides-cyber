import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import type { FakeCall, FakeResult } from "@/lib/kitWatch/testFixtures";

const { adminMock, auditMock, store, dryMock, state } = vi.hoisted(() => ({
  adminMock: vi.fn(),
  auditMock: vi.fn(),
  store: {
    listThreatsForAdmin: vi.fn(),
    createDraft: vi.fn(),
    loadThreatForAdmin: vi.fn(),
    saveDraft: vi.fn(),
    publishThreat: vi.fn(),
    retireThreat: vi.fn(),
  },
  dryMock: vi.fn(),
  state: { respond: (() => ({ data: [] })) as (c: FakeCall) => FakeResult, calls: [] as FakeCall[] },
}));

vi.mock("@/lib/adminAuth", async () => {
  const { fakeSupabase } = await import("@/lib/kitWatch/testFixtures");
  return {
    requireAdmin: adminMock,
    supabaseAdmin: {
      from: (t: string) =>
        fakeSupabase((c) => {
          state.calls.push(c);
          return state.respond(c);
        }).client.from(t),
    },
  };
});
vi.mock("@/lib/audit", () => ({ logAuditEvent: auditMock }));
vi.mock("@/lib/threatWatch/store", () => store);
vi.mock("@/lib/threatWatch/dryRun", () => ({ dryRunCounts: dryMock }));

import indexHandler from "@/pages/api/admin/threats/index";
import idHandler from "@/pages/api/admin/threats/[id]";
import publishHandler from "@/pages/api/admin/threats/[id]/publish";
import retireHandler from "@/pages/api/admin/threats/[id]/retire";
import dryRunHandler from "@/pages/api/admin/threats/[id]/dry-run";
import switchesHandler from "@/pages/api/admin/threats/switches";
import { threatDraftSchema } from "@/lib/threatWatch/catalogue";
import { STARTER_THREATS } from "@/lib/threatWatch/starters";

// node-mocks-http types the body as unknown here; the tests read fields off it.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const json = (r: { _getJSONData: () => unknown }) => r._getJSONData() as any;

type Handler = (req: NextApiRequest, res: NextApiResponse) => unknown;
const ID = "11111111-1111-4111-8111-111111111111";
const draft = threatDraftSchema.parse(STARTER_THREATS[0].draft);

function call(handler: Handler, method: RequestMethod, body?: unknown, query: Record<string, string> = { id: ID }) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body: body as Record<string, unknown>, query });
  return Promise.resolve(handler(req, res)).then(() => res);
}

beforeEach(() => {
  adminMock.mockReset().mockResolvedValue("admin-1");
  auditMock.mockReset();
  for (const fn of Object.values(store)) fn.mockReset();
  dryMock.mockReset();
  state.calls = [];
  state.respond = () => ({ data: [] });
});

afterEach(() => {
  vi.unstubAllEnvs();
});

describe("admin threat routes", () => {
  it("are admin-only, and work whether or not the board is enabled", async () => {
    adminMock.mockResolvedValue(null);
    for (const h of [indexHandler, idHandler, publishHandler, retireHandler, dryRunHandler, switchesHandler]) {
      expect((await call(h, "GET"))._getStatusCode()).toBe(403);
    }
    adminMock.mockResolvedValue("admin-1");
    vi.stubEnv("THREAT_WATCH_ENABLED", "");
    store.listThreatsForAdmin.mockResolvedValue({ ok: true, threats: [] });
    const res = await call(indexHandler, "GET");
    expect(res._getStatusCode()).toBe(200);
    expect(json(res).enabled).toBe(false);
  });

  it("reject other methods and bad ids", async () => {
    expect((await call(indexHandler, "DELETE"))._getStatusCode()).toBe(405);
    expect((await call(idHandler, "DELETE"))._getStatusCode()).toBe(405);
    expect((await call(publishHandler, "GET"))._getStatusCode()).toBe(405);
    expect((await call(retireHandler, "GET"))._getStatusCode()).toBe(405);
    expect((await call(dryRunHandler, "POST"))._getStatusCode()).toBe(405);
    expect((await call(switchesHandler, "GET"))._getStatusCode()).toBe(405);
    for (const h of [idHandler, publishHandler, retireHandler]) {
      expect((await call(h, h === idHandler ? "GET" : "POST", {}, { id: "nope" }))._getStatusCode()).toBe(400);
    }
    expect((await call(dryRunHandler, "GET", undefined, { id: "nope" }))._getStatusCode()).toBe(400);
  });
});

describe("/api/admin/threats", () => {
  it("reports whether the exposure engine is running", async () => {
    store.listThreatsForAdmin.mockResolvedValue({ ok: true, threats: [] });
    const lastRun = new Date(Date.now() - 13 * 3_600_000).toISOString();
    state.respond = (c) => (c.table === "threat_watch_runs" ? { data: { job: "engine", last_success_at: lastRun, last_started_at: lastRun, last_error: "job x: boom" } } : { data: [] });
    const stale = json(await call(indexHandler, "GET"));
    expect(stale.engine).toMatchObject({ stale: true, lastSuccessAt: lastRun, lastError: "job x: boom" });
    expect(stale.engine.message).toMatch(/13 hours ago \(limit 12\)/);
    // Each source on its own too, so one that stops doesn't hide behind the engine.
    expect(stale.sources.map((s: { key: string; stale: boolean; lastError: string }) => [s.key, s.stale, s.lastError])).toEqual([["exploited", true, "job x: boom"], ["vendors", true, "job x: boom"]]);

    state.respond = (c) => (c.table === "threat_watch_runs" ? { error: { message: "missing", code: "42P01" } } : { data: [] });
    expect(json(await call(indexHandler, "GET")).engine).toBeNull();
    state.respond = (c) => (c.table === "threat_watch_runs" ? { error: { message: "boom" } } : { data: [] });
    expect(json(await call(indexHandler, "GET"))).toMatchObject({ engine: null, sources: null });
  });

  it("lists threats with the switches", async () => {
    vi.stubEnv("THREAT_WATCH_ENABLED", "true");
    store.listThreatsForAdmin.mockResolvedValue({ ok: true, threats: [{ id: ID }] });
    state.respond = () => ({ data: [{ tool_name: "threat_watch.kev_seed", disabled: true }] });
    const res = await call(indexHandler, "GET");
    expect(json(res)).toMatchObject({
      enabled: true,
      switchesReadable: true,
      threats: [{ id: ID }],
      switches: [
        { name: "threat_watch.board", disabled: false },
        { name: "threat_watch.kev_seed", disabled: true },
        { name: "threat_watch.alerts", disabled: false },
        { name: "threat_watch.webhooks", disabled: false },
        { name: "threat_watch.advisory_seed", disabled: false },
        { name: "threat_watch.safe_checks", disabled: false },
        { name: "threat_watch.public_pages", disabled: false },
        { name: "threat_watch.auto_list", disabled: false },
      ],
    });
    state.respond = () => ({ error: { message: "x" } });
    expect(json(await call(indexHandler, "GET")).switchesReadable).toBe(false);
    store.listThreatsForAdmin.mockResolvedValue({ ok: false, status: 503, error: "Migration 090" });
    expect((await call(indexHandler, "GET"))._getStatusCode()).toBe(503);
  });

  it("creates a validated draft", async () => {
    store.createDraft.mockResolvedValue({ ok: true, id: ID });
    const res = await call(indexHandler, "POST", { draft });
    expect([res._getStatusCode(), json(res)]).toEqual([201, { id: ID }]);
    expect(store.createDraft).toHaveBeenCalledWith(expect.anything(), draft, "admin-1");
    expect((await call(indexHandler, "POST", { draft: { ...draft, slug: "Bad Slug" } }))._getStatusCode()).toBe(400);
    store.createDraft.mockResolvedValue({ ok: false, status: 409, error: "taken" });
    expect((await call(indexHandler, "POST", { draft }))._getStatusCode()).toBe(409);
  });
});

describe("/api/admin/threats/[id]", () => {
  it("loads a threat with its publish problems", async () => {
    const fact = { cve_id: "CVE-2026-1", feed: "msrc", score: "9.8" };
    state.respond = (c) => (c.table === "threat_advisory_facts" ? { data: [fact] } : { data: [] });
    store.loadThreatForAdmin.mockResolvedValue({ ok: true, row: { id: ID }, draft: { ...draft, sources: [] }, cves: [{ cve_id: "CVE-2026-1" }], versions: [] });
    expect(json(await call(idHandler, "GET"))).toMatchObject({ facts: [{ ...fact, score: 9.8 }], factsNote: null });
    store.loadThreatForAdmin.mockResolvedValue({ ok: true, row: { id: ID }, draft: { ...draft, sources: [] }, cves: [], versions: [] });
    const res = await call(idHandler, "GET");
    expect(json(res)).toMatchObject({ threat: { id: ID }, cves: [], versions: [], safeCheckAllowlist: ["builtin.web-version", "builtin.service-version"] });
    expect(json(res).problems.length).toBeGreaterThan(0);
    store.loadThreatForAdmin.mockResolvedValue({ ok: false, status: 404, error: "Threat not found" });
    expect((await call(idHandler, "GET"))._getStatusCode()).toBe(404);
  });

  it("saves a draft", async () => {
    store.saveDraft.mockResolvedValue({ ok: true, id: ID });
    const res = await call(idHandler, "PUT", { draft });
    expect(json(res)).toEqual({ ok: true, problems: [] });
    expect((await call(idHandler, "PUT", { draft, extra: 1 }))._getStatusCode()).toBe(400);
    store.saveDraft.mockResolvedValue({ ok: false, status: 409, error: "taken" });
    expect((await call(idHandler, "PUT", { draft }))._getStatusCode()).toBe(409);
  });
});

describe("publish, retire and dry run", () => {
  it("publishes with a change note", async () => {
    store.publishThreat.mockResolvedValue({ ok: true, version: 2 });
    expect(json(await call(publishHandler, "POST", { changeNote: "Fixed KB list" }))).toEqual({ version: 2 });
    expect(store.publishThreat).toHaveBeenCalledWith(expect.anything(), ID, "admin-1", "Fixed KB list");
    await call(publishHandler, "POST");
    expect(store.publishThreat).toHaveBeenLastCalledWith(expect.anything(), ID, "admin-1", null);
    store.publishThreat.mockResolvedValue({ ok: false, status: 400, error: "Add at least one source" });
    expect(json(await call(publishHandler, "POST", {}))).toEqual({ error: "Add at least one source" });
    expect((await call(publishHandler, "POST", { changeNote: 5 }))._getStatusCode()).toBe(400);
  });

  it("retires with a reason", async () => {
    store.retireThreat.mockResolvedValue({ ok: true, id: ID });
    expect(json(await call(retireHandler, "POST", { reason: "Superseded" }))).toEqual({ ok: true });
    expect(store.retireThreat).toHaveBeenCalledWith(expect.anything(), ID, "admin-1", "Superseded");
    store.retireThreat.mockResolvedValue({ ok: false, status: 409, error: "Only a published threat can be retired." });
    expect((await call(retireHandler, "POST", {}))._getStatusCode()).toBe(409);
    expect((await call(retireHandler, "POST", { reason: 1 }))._getStatusCode()).toBe(400);
  });

  it("dry-runs the saved draft's rules", async () => {
    store.loadThreatForAdmin.mockResolvedValue({ ok: true, row: { id: ID }, draft, cves: [], versions: [] });
    dryMock.mockResolvedValue({ ok: true, counts: { exposed: 1, possiblyExposed: 0, accounts: 1, assetsEvaluated: 3, truncatedDevices: 0, engine: "exposure_engine" } });
    expect(json(await call(dryRunHandler, "GET")).counts.exposed).toBe(1);
    expect(dryMock).toHaveBeenCalledWith(expect.anything(), { rules: draft.rules });
    dryMock.mockResolvedValue({ ok: false, status: 500, error: "boom" });
    expect((await call(dryRunHandler, "GET"))._getStatusCode()).toBe(500);
    store.loadThreatForAdmin.mockResolvedValue({ ok: false, status: 404, error: "Threat not found" });
    expect((await call(dryRunHandler, "GET"))._getStatusCode()).toBe(404);
  });
});

describe("/api/admin/threats/switches", () => {
  it("flips a Threat Watch switch and audits it like the scan-tool switches", async () => {
    const res = await call(switchesHandler, "PATCH", { name: "threat_watch.board", disabled: true });
    expect(res._getStatusCode()).toBe(200);
    expect(state.calls[0]).toMatchObject({ table: "tool_kill_switches", op: "upsert", values: { tool_name: "threat_watch.board", disabled: true, updated_by: "admin-1" } });
    expect(auditMock).toHaveBeenCalledWith(expect.anything(), { actorId: "admin-1", ownerId: null, action: "admin.tool_disabled", resourceType: "threat_watch_switch", resourceId: "threat_watch.board" });
    await call(switchesHandler, "PATCH", { name: "threat_watch.board", disabled: false });
    expect(auditMock).toHaveBeenLastCalledWith(expect.anything(), expect.objectContaining({ action: "admin.tool_enabled" }));
  });

  it("refuses other switch names and bad values, and reports write errors", async () => {
    expect((await call(switchesHandler, "PATCH", { name: "nuclei", disabled: true }))._getStatusCode()).toBe(400);
    expect((await call(switchesHandler, "PATCH", { name: "threat_watch.board", disabled: "yes" }))._getStatusCode()).toBe(400);
    state.respond = () => ({ error: { message: "down" } });
    expect((await call(switchesHandler, "PATCH", { name: "threat_watch.board", disabled: true }))._getStatusCode()).toBe(500);
    expect(auditMock).not.toHaveBeenCalled();
  });
});
