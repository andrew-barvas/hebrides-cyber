import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import type { FindingRow } from "@/lib/findingsView";

const mocks = vi.hoisted(() => ({
  authenticateApiRequest: vi.fn(),
  loadFindingsView: vi.fn(),
  loadResolvedLifecycle: vi.fn(),
  loadTriageForOwner: vi.fn(),
  loadWorkStatuses: vi.fn(),
  loadCommentCounts: vi.fn(),
  canAct: vi.fn(),
  canView: vi.fn(),
}));

vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: mocks.authenticateApiRequest, supabaseAdmin: {} }));
vi.mock("@/lib/teamAccess", () => ({ callerCanActFor: mocks.canAct, callerCanView: mocks.canView }));
vi.mock("@/lib/findingsView", async (importOriginal) => ({ ...(await importOriginal<object>()), loadFindingsView: mocks.loadFindingsView }));
vi.mock("@/lib/findingBoard", async (importOriginal) => ({ ...(await importOriginal<object>()), loadResolvedLifecycle: mocks.loadResolvedLifecycle }));
vi.mock("@/lib/findingTriage", async (importOriginal) => ({ ...(await importOriginal<object>()), loadTriageForOwner: mocks.loadTriageForOwner }));
vi.mock("@/lib/findingWork", async (importOriginal) => ({
  ...(await importOriginal<object>()),
  loadWorkStatuses: mocks.loadWorkStatuses,
  loadCommentCounts: mocks.loadCommentCounts,
}));

import handler from "@/pages/api/findings/board";

const TEAM_OWNER = "22222222-2222-4222-8222-222222222222";

function row(checkId: string, overrides: Partial<FindingRow> = {}): FindingRow {
  return {
    key: `shop.example ${checkId}`, host: "shop.example", checkId, checkBase: checkId, category: "headers", severity: "medium",
    title: checkId, detail: null, firstSeenAt: "2026-11-01T00:00:00Z", ageDays: 40, slaState: null, slaDueAt: null,
    knownExploited: false, ransomware: false, epss: null, cvssScore: null, cveIds: [], scanId: "s1", triage: null,
    exploitabilityAssessment: null, status: "open", statusSince: null, stillDetected: false, ...overrides,
  };
}

type Column = { id: string; total: number; cards: Array<{ checkId: string; status: string; previous: string | null; commentCount: number }> };
type Body = { available: boolean; canAct: boolean; workAvailable: boolean; columns: Column[]; error?: string; resolvedWindowDays: number };
const json = (res: { _getJSONData(): unknown }) => res._getJSONData() as Body;

function call(query: Record<string, string> = {}, method: RequestMethod = "GET") {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query });
  return handler(req, res).then(() => res);
}

describe("GET /api/findings/board", () => {
  beforeEach(() => {
    mocks.authenticateApiRequest.mockReset().mockResolvedValue({ ownerId: "o1", via: "session" });
    mocks.canAct.mockReset().mockResolvedValue(false);
    mocks.canView.mockReset().mockResolvedValue(false);
    mocks.loadFindingsView.mockReset().mockResolvedValue({
      ok: true,
      data: {
        available: true, triageAvailable: true, workAvailable: true, slaEnabled: false, detailComplete: true, truncated: false, detailByHost: new Map(),
        rows: [
          row("a"),
          row("b", { status: "in_progress", statusSince: "2026-12-10T00:00:00Z" }),
          row("c", { status: "snoozed", triage: { state: "snoozed", reason: "later", expiresAt: "2027-01-01T00:00:00Z" } }),
          row("d", { severity: "critical" }),
        ],
      },
    });
    mocks.loadResolvedLifecycle.mockReset().mockResolvedValue({
      rows: [{ target_host: "shop.example", check_id: "e", severity: "high", title: "E", first_seen_at: "2026-11-01T00:00:00Z", last_seen_at: "2026-12-01T00:00:00Z", resolved_at: "2026-12-12T00:00:00Z", last_scan_id: "s2" }],
      error: null,
    });
    mocks.loadTriageForOwner.mockReset().mockResolvedValue({ rows: [], available: true, error: null });
    mocks.loadWorkStatuses.mockReset().mockResolvedValue({
      rows: [{ owner: "o1", target_host: "shop.example", check_id: "e", status: "awaiting_validation", set_by: "o1", set_at: "2026-12-05T00:00:00Z" }],
      available: true,
      error: null,
    });
    mocks.loadCommentCounts.mockReset().mockResolvedValue(new Map([["shop.example a", 2]]));
  });

  it("requires GET and authentication", async () => {
    expect((await call({}, "POST"))._getStatusCode()).toBe(405);
    mocks.authenticateApiRequest.mockResolvedValue(null);
    expect((await call())._getStatusCode()).toBe(401);
  });

  it("puts each finding in its status column, with the resolved column last", async () => {
    const res = await call();
    expect(res._getStatusCode()).toBe(200);
    const body = json(res);
    expect(body).toMatchObject({ available: true, workAvailable: true, canAct: true, resolvedWindowDays: 30 });
    const ids = Object.fromEntries(body.columns.map((c) => [c.id, c.cards.map((card) => card.checkId)]));
    expect(ids).toEqual({ open: ["d", "a"], in_progress: ["b"], mitigated: [], awaiting_validation: [], closed: ["c"], resolved: ["e"] });
    expect(body.columns[0].cards[1].commentCount).toBe(2);
    expect(body.columns[5].cards[0]).toMatchObject({ status: "resolved", previous: "awaiting_validation" });
  });

  it("shows an empty resolved column if it can't be read", async () => {
    mocks.loadResolvedLifecycle.mockResolvedValue({ rows: [], error: "boom" });
    const errors = vi.spyOn(console, "error").mockImplementation(() => {});
    const body = json(await call());
    expect(body.columns.find((c) => c.id === "resolved")!.cards).toEqual([]);
    errors.mockRestore();
  });

  it("answers unavailable before migration 043 and 500 on a failed load", async () => {
    mocks.loadFindingsView.mockResolvedValue({ ok: true, data: { available: false, rows: [] } });
    expect(json(await call())).toMatchObject({ available: false, columns: [] });
    mocks.loadFindingsView.mockResolvedValue({ ok: false, error: "Could not load findings" });
    const errors = vi.spyOn(console, "error").mockImplementation(() => {});
    expect((await call())._getStatusCode()).toBe(500);
    errors.mockRestore();
  });

  it("shows a team owner's board read-only to a non-acting member", async () => {
    mocks.canView.mockResolvedValue(true);
    const body = json(await call({ account: TEAM_OWNER }));
    expect(body.canAct).toBe(false);
    expect(mocks.loadFindingsView).toHaveBeenCalledWith(expect.anything(), TEAM_OWNER, expect.any(Date));
    mocks.canView.mockResolvedValue(false);
    expect((await call({ account: TEAM_OWNER }))._getStatusCode()).toBe(404);
  });
});
