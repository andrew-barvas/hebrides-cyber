import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import type { FakeCall, FakeResult } from "@/lib/kitWatch/testFixtures";

const { authMock, gateMock, boardMock, oneMock, pageMock, errorMock, state } = vi.hoisted(() => ({
  authMock: vi.fn(),
  gateMock: vi.fn(),
  boardMock: vi.fn(),
  oneMock: vi.fn(),
  pageMock: vi.fn(),
  errorMock: vi.fn(),
  state: { respond: (() => ({ data: [] })) as (c: FakeCall) => FakeResult },
}));

vi.mock("@/lib/apiAuth", async () => {
  const { fakeSupabase } = await import("@/lib/kitWatch/testFixtures");
  return {
    authenticateApiRequest: authMock,
    supabaseAdmin: { from: (t: string) => fakeSupabase((c) => state.respond(c)).client.from(t) },
  };
});
vi.mock("@/lib/planAccess", async (orig) => ({ ...(await orig<typeof import("@/lib/planAccess")>()), planGate: gateMock }));
vi.mock("@/lib/threatWatch/board", () => ({ loadBoard: boardMock, loadPublishedThreat: oneMock }));
vi.mock("@/lib/threatWatch/exposures", () => ({ loadExposurePage: pageMock }));
vi.mock("@sentry/nextjs", () => ({ captureMessage: errorMock, captureException: errorMock }));

import listHandler from "@/pages/api/threats/index";
import slugHandler from "@/pages/api/threats/[slug]";
import exposuresHandler from "@/pages/api/threats/[slug]/exposures";

// node-mocks-http types the body as unknown here; the tests read fields off it.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const json = (r: { _getJSONData: () => unknown }) => r._getJSONData() as any;

const card = { slug: "nemesiis", name: "NemesIIS", version: 1 };

function call(handler: (req: NextApiRequest, res: NextApiResponse) => unknown, method: RequestMethod = "GET", query: Record<string, string> = {}) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query });
  return Promise.resolve(handler(req, res)).then(() => res);
}

beforeEach(() => {
  vi.stubEnv("THREAT_WATCH_ENABLED", "true");
  authMock.mockReset().mockResolvedValue({ ownerId: "owner-1", via: "session" });
  gateMock.mockReset().mockResolvedValue("ok");
  boardMock.mockReset().mockResolvedValue({ ok: true, threats: [card] });
  oneMock.mockReset().mockResolvedValue({ ok: true, threat: card, threatId: "t1" });
  pageMock.mockReset().mockResolvedValue({ ok: true, exposures: [{ id: "e1" }], nextCursor: "c2" });
  state.respond = () => ({ data: [] });
  vi.spyOn(console, "error").mockImplementation(() => {});
});

afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe("/api/threats gates", () => {
  it("doesn't exist while THREAT_WATCH_ENABLED is off", async () => {
    vi.stubEnv("THREAT_WATCH_ENABLED", "");
    expect((await call(listHandler))._getStatusCode()).toBe(404);
    expect((await call(slugHandler, "GET", { slug: "nemesiis" }))._getStatusCode()).toBe(404);
    expect(authMock).not.toHaveBeenCalled();
  });

  it("is GET only, and needs a logged-in session", async () => {
    expect((await call(listHandler, "POST"))._getStatusCode()).toBe(405);
    authMock.mockResolvedValueOnce(null);
    expect((await call(listHandler))._getStatusCode()).toBe(401);
    authMock.mockResolvedValueOnce({ ownerId: "owner-1", via: "key" });
    expect((await call(listHandler))._getStatusCode()).toBe(403);
  });

  it("is on every paid plan, through planGate", async () => {
    await call(listHandler);
    expect(gateMock).toHaveBeenCalledWith(expect.anything(), "owner-1", "basic");
    gateMock.mockResolvedValueOnce("denied");
    const denied = await call(listHandler);
    expect([denied._getStatusCode(), json(denied).code]).toEqual([403, "plan_required"]);
    gateMock.mockResolvedValueOnce("error");
    const failed = await call(listHandler);
    expect(failed._getStatusCode()).toBe(500);
    expect(json(failed).error).not.toMatch(/plan lookup failed/);
  });

  it("answers 503 paused while the board's kill switch is off, and stays up if the switches can't be read", async () => {
    state.respond = () => ({ data: [{ tool_name: "threat_watch.board", disabled: true }] });
    const paused = await call(listHandler);
    expect([paused._getStatusCode(), json(paused).code]).toEqual([503, "paused"]);
    state.respond = () => ({ error: { message: "down" } });
    expect((await call(listHandler))._getStatusCode()).toBe(200);
  });
});

describe("GET /api/threats", () => {
  it("lists the published threats, never cached", async () => {
    const res = await call(listHandler);
    expect(res._getStatusCode()).toBe(200);
    expect(json(res)).toEqual({ threats: [card], check: { lastFinishedAt: null, late: true, failed: false } });
    expect(res.getHeader("Cache-Control")).toBe("private, no-store");
    // The caller's own counts ("your status") come with the board.
    expect(boardMock).toHaveBeenCalledWith(expect.anything(), "owner-1");
  });

  it("says when the check last finished, without the error it hit, and still answers if that can't be read", async () => {
    const at = new Date(Date.now() - 20 * 3_600_000).toISOString();
    state.respond = (c) => (c.table === "threat_watch_runs" ? { data: { job: "engine", last_success_at: at, last_started_at: null, last_error: "relation secret_table broke" } } : { data: [] });
    const late = await call(listHandler);
    expect(json(late).check).toEqual({ lastFinishedAt: at, late: true, failed: true });
    expect(JSON.stringify(json(late))).not.toMatch(/secret_table/);
    state.respond = (c) => (c.table === "threat_watch_runs" ? { error: { message: "down" } } : { data: [] });
    const unread = await call(slugHandler, "GET", { slug: "nemesiis" });
    expect([unread._getStatusCode(), json(unread)]).toEqual([200, { threat: card, check: null }]);
  });

  it("hides database detail", async () => {
    boardMock.mockResolvedValueOnce({ ok: false, status: 500, error: "relation threat_versions broke" });
    const res = await call(listHandler);
    expect(res._getStatusCode()).toBe(500);
    expect(JSON.stringify(json(res))).not.toMatch(/threat_versions/);
    boardMock.mockResolvedValueOnce({ ok: false, status: 503, error: "x" });
    expect((await call(listHandler))._getStatusCode()).toBe(503);
  });
});

describe("GET /api/threats/[slug]", () => {
  it("returns one published threat", async () => {
    const res = await call(slugHandler, "GET", { slug: "nemesiis" });
    expect(json(res)).toEqual({ threat: card, check: { lastFinishedAt: null, late: true, failed: false } });
    expect(oneMock).toHaveBeenCalledWith(expect.anything(), "nemesiis", "owner-1");
  });

  it("is 404 for a draft, retired or unknown slug, and for a malformed one", async () => {
    oneMock.mockResolvedValueOnce({ ok: true, threat: null });
    expect((await call(slugHandler, "GET", { slug: "iis2bleed" }))._getStatusCode()).toBe(404);
    expect((await call(slugHandler, "GET", { slug: "../x" }))._getStatusCode()).toBe(404);
    expect(oneMock).toHaveBeenCalledTimes(1);
  });

  it("maps load errors", async () => {
    oneMock.mockResolvedValueOnce({ ok: false, status: 503, error: "x" });
    expect((await call(slugHandler, "GET", { slug: "nemesiis" }))._getStatusCode()).toBe(503);
    oneMock.mockResolvedValueOnce({ ok: false, status: 500, error: "boom" });
    const res = await call(slugHandler, "GET", { slug: "nemesiis" });
    expect(res._getStatusCode()).toBe(500);
    expect(JSON.stringify(json(res))).not.toMatch(/boom/);
  });
});

describe("GET /api/threats/[slug]/exposures", () => {
  const published = (c: FakeCall): FakeResult => (c.table === "threats" ? { data: { id: "t1" } } : { data: [] });

  it("pages one threat's per-asset answers for the caller, never cached", async () => {
    state.respond = published;
    const res = await call(exposuresHandler, "GET", { slug: "nemesiis", cursor: "abc", limit: "20" });
    expect(res._getStatusCode()).toBe(200);
    expect(json(res)).toEqual({ exposures: [{ id: "e1" }], nextCursor: "c2" });
    expect(res.getHeader("Cache-Control")).toBe("private, no-store");
    expect(pageMock).toHaveBeenCalledWith(expect.anything(), "owner-1", "t1", { cursor: "abc", limit: 20 });
    await call(exposuresHandler, "GET", { slug: "nemesiis", limit: "lots" });
    expect(pageMock).toHaveBeenLastCalledWith(expect.anything(), "owner-1", "t1", { cursor: null, limit: undefined });
  });

  it("has the board's gates, then Pro and up", async () => {
    vi.stubEnv("THREAT_WATCH_ENABLED", "");
    expect((await call(exposuresHandler, "GET", { slug: "nemesiis" }))._getStatusCode()).toBe(404);
    vi.stubEnv("THREAT_WATCH_ENABLED", "true");
    expect((await call(exposuresHandler, "POST", { slug: "nemesiis" }))._getStatusCode()).toBe(405);
    authMock.mockResolvedValueOnce(null);
    expect((await call(exposuresHandler, "GET", { slug: "nemesiis" }))._getStatusCode()).toBe(401);

    state.respond = published;
    gateMock.mockImplementation(async (_s: unknown, _o: string, tier: string) => (tier === "pro" ? "denied" : "ok"));
    const basic = await call(exposuresHandler, "GET", { slug: "nemesiis" });
    expect([basic._getStatusCode(), json(basic).code]).toEqual([403, "plan_required"]);
    expect(gateMock).toHaveBeenCalledWith(expect.anything(), "owner-1", "pro");
    gateMock.mockImplementation(async (_s: unknown, _o: string, tier: string) => (tier === "pro" ? "error" : "ok"));
    const failed = await call(exposuresHandler, "GET", { slug: "nemesiis" });
    expect(failed._getStatusCode()).toBe(500);
    expect(pageMock).not.toHaveBeenCalled();
  });

  it("is 404 for a malformed, draft or unknown slug", async () => {
    expect((await call(exposuresHandler, "GET", { slug: "../x" }))._getStatusCode()).toBe(404);
    state.respond = () => ({ data: null });
    expect((await call(exposuresHandler, "GET", { slug: "iis2bleed" }))._getStatusCode()).toBe(404);
    expect(pageMock).not.toHaveBeenCalled();
  });

  it("maps errors without leaking database detail", async () => {
    state.respond = (c) => (c.table === "threats" ? { error: { message: "relation threats broke" } } : { data: [] });
    const lookup = await call(exposuresHandler, "GET", { slug: "nemesiis" });
    expect(lookup._getStatusCode()).toBe(500);
    expect(JSON.stringify(json(lookup))).not.toMatch(/relation/);

    state.respond = published;
    pageMock.mockResolvedValueOnce({ ok: false, status: 400, error: "That page link isn't valid. Reload the page." });
    expect((await call(exposuresHandler, "GET", { slug: "nemesiis", cursor: "x" }))._getStatusCode()).toBe(400);
    pageMock.mockResolvedValueOnce({ ok: false, status: 503, error: "not migrated" });
    expect((await call(exposuresHandler, "GET", { slug: "nemesiis" }))._getStatusCode()).toBe(503);
    pageMock.mockResolvedValueOnce({ ok: false, status: 500, error: "column threat_exposures.x broke" });
    const broken = await call(exposuresHandler, "GET", { slug: "nemesiis" });
    expect(broken._getStatusCode()).toBe(500);
    expect(JSON.stringify(json(broken))).not.toMatch(/threat_exposures/);
  });
});
