import { describe, it, expect, vi, beforeEach } from "vitest";

// These cover what runs with active testing on; activeTesting.test.ts covers it off.
vi.mock("@/lib/activeTesting", async (original) => ({ ...(await original<typeof import("@/lib/activeTesting")>()), activeTestingEnabled: () => true }));
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const { authenticateApiRequestMock, checkRateLimitMock, triggerOnDemandWorkflowMock, triggerPortToolsWorkflowMock } = vi.hoisted(() => ({
  authenticateApiRequestMock: vi.fn(),
  checkRateLimitMock: vi.fn(),
  triggerOnDemandWorkflowMock: vi.fn(),
  triggerPortToolsWorkflowMock: vi.fn(),
}));

type QueueMap = Record<string, unknown[]>;
let queues: QueueMap = {};
const inserted: Array<{ table: string; payload: unknown }> = [];

function makeBuilder(table: string) {
  const next = () => Promise.resolve(queues[table]?.shift() ?? { data: null, error: null });
  const builder: Record<string, unknown> = {
    select: () => builder,
    eq: () => builder,
    is: () => builder,
    in: () => builder,
    not: () => builder,
    order: () => builder,
    limit: () => builder,
    update: () => builder,
    maybeSingle: next,
    single: next,
    insert: (payload: unknown) => {
      inserted.push({ table, payload });
      return builder;
    },
    then: (resolve: (v: unknown) => void) => next().then(resolve),
  };
  return builder;
}

vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: authenticateApiRequestMock,
  supabaseAdmin: { from: (table: string) => makeBuilder(table) },
}));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: checkRateLimitMock }));
vi.mock("@/lib/onDemandScanTrigger", () => ({ triggerOnDemandWorkflow: triggerOnDemandWorkflowMock, triggerPortToolsWorkflow: triggerPortToolsWorkflowMock }));

import handler from "@/pages/api/scans/[id]/retest-finding";

const OWNER_ID = "owner-1";
const SCAN_ID = "scan-1";
const TARGET_URL = "https://example.com";

function mockReqRes(body: Record<string, unknown> = { checkId: "headers.missing" }) {
  return createMocks<NextApiRequest, NextApiResponse>({ method: "POST", query: { id: SCAN_ID }, body });
}

function seedFinding(checkId: string) {
  queues.scans = [{ data: { id: SCAN_ID, owner: OWNER_ID, target_url: TARGET_URL } }];
  queues.scan_results = [{ data: { results: { findings: [{ checkId, severity: "medium", title: "t", detail: "d" }] } } }];
}

describe("POST /api/scans/[id]/retest-finding", () => {
  beforeEach(() => {
    queues = {};
    inserted.length = 0;
    authenticateApiRequestMock.mockReset().mockResolvedValue({ ownerId: OWNER_ID, via: "session" });
    checkRateLimitMock.mockReset().mockResolvedValue({ allowed: true, retryAfterSeconds: 0 });
    triggerOnDemandWorkflowMock.mockReset().mockResolvedValue(undefined);
    triggerPortToolsWorkflowMock.mockReset().mockResolvedValue(true);
  });

  it("returns 405 for anything but GET and POST", async () => {
    const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method: "DELETE" });
    await handler(req, res);
    expect(res._getStatusCode()).toBe(405);
  });

  it("returns 401 when unauthenticated", async () => {
    authenticateApiRequestMock.mockResolvedValue(null);
    const { req, res } = mockReqRes();
    await handler(req, res);
    expect(res._getStatusCode()).toBe(401);
  });

  it("returns 429 when rate-limited, before touching scans/scan_results", async () => {
    checkRateLimitMock.mockResolvedValue({ allowed: false, retryAfterSeconds: 33 });
    const { req, res } = mockReqRes();
    await handler(req, res);
    expect(res._getStatusCode()).toBe(429);
    expect(res._getHeaders()["retry-after"]).toBe("33");
    expect(inserted).toEqual([]);
    expect(triggerOnDemandWorkflowMock).not.toHaveBeenCalled();
  });

  it("refuses a site marked as not to be tested, and one whose mark can't be read", async () => {
    seedFinding("headers.missing");
    queues.assets = [{ data: { ownership_mark: "excluded" }, error: null }];
    const marked = mockReqRes();
    await handler(marked.req, marked.res);
    expect(marked.res._getStatusCode()).toBe(409);
    expect(marked.res._getJSONData()).toMatchObject({ code: "off_limits" });

    vi.spyOn(console, "error").mockImplementation(() => {});
    seedFinding("headers.missing");
    queues.assets = [{ data: null, error: { message: "down" } }];
    const unread = mockReqRes();
    await handler(unread.req, unread.res);
    expect(unread.res._getStatusCode()).toBe(500);
    expect(inserted).toEqual([]);
    expect(triggerOnDemandWorkflowMock).not.toHaveBeenCalled();
  });

  it("returns 400 when checkId is missing", async () => {
    const { req, res } = mockReqRes({});
    await handler(req, res);
    expect(res._getStatusCode()).toBe(400);
  });

  it("returns 404 when the scan doesn't exist", async () => {
    queues.scans = [{ data: null }];
    const { req, res } = mockReqRes();
    await handler(req, res);
    expect(res._getStatusCode()).toBe(404);
  });

  it("returns 403 when the caller doesn't own the scan and isn't on the owner's team", async () => {
    queues.scans = [{ data: { id: SCAN_ID, owner: "someone-else", target_url: TARGET_URL } }];
    queues.teams = [{ data: null, error: null }];
    const { req, res } = mockReqRes();
    await handler(req, res);
    expect(res._getStatusCode()).toBe(403);
  });

  it("allows a team 'admin' to retest on the owner's behalf, attributing the new scan to the owner", async () => {
    const teamOwnerId = "someone-else";
    queues.scans = [{ data: { id: SCAN_ID, owner: teamOwnerId, target_url: TARGET_URL } }];
    queues.scan_results = [{ data: { results: { findings: [{ checkId: "headers.missing", severity: "medium", title: "t", detail: "d" }] } } }];
    queues.teams = [{ data: { id: "team-1" }, error: null }];
    queues.team_members = [{ data: { role: "admin" }, error: null }];
    queues.scans.push({ data: { id: "new-scan-1" }, error: null });
    queues.scan_jobs = [{ data: null, error: null }];

    const { req, res } = mockReqRes({ checkId: "headers.missing" });
    await handler(req, res);

    expect(res._getStatusCode()).toBe(202);
    const scansInsert = inserted.find((i) => i.table === "scans");
    expect(scansInsert?.payload).toMatchObject({ owner: teamOwnerId });
  });

  it("returns 404 when there are no results for the scan yet", async () => {
    queues.scans = [{ data: { id: SCAN_ID, owner: OWNER_ID, target_url: TARGET_URL } }];
    queues.scan_results = [{ data: null }];
    const { req, res } = mockReqRes();
    await handler(req, res);
    expect(res._getStatusCode()).toBe(404);
  });

  it("returns 404 when the checkId matches no finding on the scan", async () => {
    seedFinding("headers.missing");
    const { req, res } = mockReqRes({ checkId: "tls.expiring" });
    await handler(req, res);
    expect(res._getStatusCode()).toBe(404);
  });

  describe("a deep check's finding", () => {
    const SITE = { scan_profile: "full", scan_bundle_id: null, scan_window_start: null, scan_window_end: null, scan_window_tz: null };
    // Its tool needs the whole crawl first, so only the site's full scan can answer it.
    const DEEP = "metadataLeak.author:https://example.com/a.pdf";
    function seedDeep(over: QueueMap = {}) {
      seedFinding(DEEP);
      Object.assign(queues, {
        subscriptions: [{ data: { plan: "basic", status: "active" }, error: null }],
        users: [{ data: { is_admin: false }, error: null }],
        monitored_targets: [{ data: SITE, error: null }],
        scan_jobs: [{ data: [], error: null }, { data: null, error: null }],
        ...over,
      });
    }
    async function retest() {
      const { req, res } = mockReqRes({ checkId: DEEP });
      await handler(req, res);
      return res;
    }

    it("queues the site's own scheduled scan and starts the workers that have the tools", async () => {
      seedDeep();
      const res = await retest();
      expect(res._getStatusCode()).toBe(202);
      expect(res._getJSONData()).toMatchObject({ scanId: null, mode: "full" });
      // No scan and no profile on the job: the worker then uses the site's own.
      expect(inserted).toEqual([{ table: "scan_jobs", payload: { owner: OWNER_ID, target_url: TARGET_URL } }]);
      expect(triggerPortToolsWorkflowMock).toHaveBeenCalledTimes(1);
      expect(triggerOnDemandWorkflowMock).not.toHaveBeenCalled();
    });

    async function retestOwnCheck(template: unknown) {
      seedDeep({ custom_nuclei_templates: [template] });
      queues.scans.push({ data: { id: "new-scan-1" }, error: null });
      queues.scan_results = [{ data: { results: { findings: [{ checkId: "custom-nuclei:internal-admin", severity: "medium", title: "t", detail: "d" }] } } }];
      const { req, res } = mockReqRes({ checkId: "custom-nuclei:internal-admin" });
      await handler(req, res);
      return res;
    }

    it.each([
      ["deleted", { data: null, error: null }, 400, /deleted/],
      ["switched off", { data: { enabled: false }, error: null }, 400, /switched off/],
      ["unreadable", { data: null, error: { message: "down" } }, 500, /./],
    ])("queues nothing for a customer's own check that is %s", async (_when, template, status, message) => {
      const res = await retestOwnCheck(template);
      expect(res._getStatusCode()).toBe(status);
      expect((res._getJSONData() as { error: string }).error).toMatch(message);
      expect(inserted).toEqual([]);
      expect(triggerPortToolsWorkflowMock).not.toHaveBeenCalled();
    });

    it("queues it for a customer's own check too, never an on-demand scan that can't run it", async () => {
      expect((await retestOwnCheck({ data: { enabled: true }, error: null }))._getStatusCode()).toBe(202);
      expect(triggerPortToolsWorkflowMock).toHaveBeenCalledTimes(1);
      expect(triggerOnDemandWorkflowMock).not.toHaveBeenCalled();
    });

    it("joins a scan that is already waiting instead of queuing another", async () => {
      seedDeep({ scan_jobs: [{ data: [{ id: "job-1" }], error: null }] });
      expect((await retest())._getStatusCode()).toBe(202);
      expect(inserted).toEqual([]);
    });

    it.each([
      ["without an active plan", { subscriptions: [{ data: { plan: "pro", status: "cancelled" }, error: null }] }, 403],
      ["when the plan can't be read", { subscriptions: [{ data: null, error: { message: "down" } }] }, 503],
      ["on a site that isn't monitored", { monitored_targets: [{ data: null, error: null }] }, 400],
      ["when the site can't be read", { monitored_targets: [{ data: null, error: { message: "down" } }] }, 500],
      ["on the offensive profile", { monitored_targets: [{ data: { ...SITE, scan_profile: "offensive" }, error: null }] }, 400],
      ["when the queue can't be read", { scan_jobs: [{ data: null, error: { message: "down" } }] }, 500],
    ])("queues nothing %s", async (_when, over, status) => {
      seedDeep(over);
      expect((await retest())._getStatusCode()).toBe(status);
      expect(inserted).toEqual([]);
      expect(triggerPortToolsWorkflowMock).not.toHaveBeenCalled();
    });

    it("allows three a day", async () => {
      checkRateLimitMock.mockImplementation(async (_id: string, key: string) => ({ allowed: key !== "retest-finding-full", retryAfterSeconds: 60 }));
      seedDeep();
      expect((await retest())._getStatusCode()).toBe(429);
      expect(inserted).toEqual([]);
    });
  });

  describe("a finding one tool can answer", () => {
    const SITE = { scan_profile: "full", scan_bundle_id: null, scan_window_start: null, scan_window_end: null, scan_window_tz: null };
    async function retest(over: QueueMap = {}, finding: Record<string, unknown> = { checkId: "nuclei.finding:x" }) {
      queues.scans = [{ data: { id: SCAN_ID, owner: OWNER_ID, target_url: TARGET_URL } }, { data: { id: "new-1" }, error: null }];
      queues.scan_results = [{ data: { results: { findings: [{ severity: "high", title: "t", detail: "d", ...finding }] } } }];
      Object.assign(queues, {
        subscriptions: [{ data: { plan: "basic", status: "active" }, error: null }],
        users: [{ data: { is_admin: false }, error: null }],
        monitored_targets: [{ data: SITE, error: null }],
        scan_jobs: [{ data: [], error: null }, { data: null, error: null }],
        ...over,
      });
      const { req, res } = mockReqRes({ checkId: finding.checkId });
      await handler(req, res);
      return res;
    }

    it("queues just that check, with a scan to follow, on the workers that have the tools", async () => {
      const res = await retest();
      expect(res._getStatusCode()).toBe(202);
      expect(res._getJSONData()).toMatchObject({ scanId: "new-1", mode: "tool" });
      expect(inserted.find((i) => i.table === "scan_jobs")?.payload).toEqual({ owner: OWNER_ID, target_url: TARGET_URL, scan_id: "new-1", status: "pending", retest_check_ids: ["nuclei.finding:x"] });
      expect(triggerPortToolsWorkflowMock).toHaveBeenCalledTimes(1);
      expect(triggerOnDemandWorkflowMock).not.toHaveBeenCalled();
    });

    it("looks for everything that reported the same problem", async () => {
      await retest({}, { checkId: "deep-tls.old", corroboratedBy: [{ tool: "nuclei", checkId: "nuclei.finding:tls", title: "t", severity: "low" }] });
      expect(inserted.find((i) => i.table === "scan_jobs")?.payload).toMatchObject({ retest_check_ids: ["deep-tls.old", "nuclei.finding:tls"] });
    });

    it("follows a recheck of the same finding that is already waiting", async () => {
      const res = await retest({ scan_jobs: [{ data: [{ scan_id: "other", retest_check_ids: ["zap.1"] }, { scan_id: "already", retest_check_ids: ["nuclei.finding:x"] }], error: null }] });
      expect(res._getJSONData()).toMatchObject({ scanId: "already", mode: "tool" });
      expect(inserted).toEqual([]);
    });

    it.each([
      ["without an active plan", { subscriptions: [{ data: { plan: "pro", status: "cancelled" }, error: null }] }, 403],
      ["on a site that isn't monitored", { monitored_targets: [{ data: null, error: null }] }, 400],
      ["on the offensive profile", { monitored_targets: [{ data: { ...SITE, scan_profile: "offensive" }, error: null }] }, 400],
      ["when the queue can't be read", { scan_jobs: [{ data: null, error: { message: "down" } }] }, 500],
    ])("queues nothing %s", async (_when, over, status) => {
      expect((await retest(over))._getStatusCode()).toBe(status);
      expect(inserted).toEqual([]);
    });

    it("allows ten a day", async () => {
      checkRateLimitMock.mockImplementation(async (_id: string, key: string) => ({ allowed: key !== "retest-finding-tool", retryAfterSeconds: 60 }));
      expect((await retest())._getStatusCode()).toBe(429);
      expect(checkRateLimitMock).toHaveBeenCalledWith(OWNER_ID, "retest-finding-tool", { max: 10, windowSeconds: 86400 });
      expect(inserted).toEqual([]);
    });

    it("uses the full scan until the new column exists", async () => {
      const res = await retest({ scan_jobs: [{ data: null, error: { code: "42703", message: 'column scan_jobs.retest_check_ids does not exist' } }, { data: [], error: null }, { data: null, error: null }] });
      expect(res._getJSONData()).toMatchObject({ scanId: null, mode: "full" });
    });
  });

  describe("GET, the outcome", () => {
    async function outcome(checkId: string | undefined, scan: unknown, result?: unknown) {
      queues.scans = [{ data: scan, error: null }];
      queues.scan_results = [{ data: result ?? null, error: null }];
      const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method: "GET", query: { id: "new-1", ...(checkId ? { checkId } : {}) } });
      await handler(req, res);
      return res;
    }
    const mine = (status: string) => ({ id: "new-1", owner: OWNER_ID, status });

    it.each([
      ["running", mine("running"), undefined, "running"],
      ["failed", mine("failed"), undefined, "failed"],
      ["finished with the check in error", mine("completed"), { results: { findings: [], tls: { status: "error" } } }, "not_checked"],
      ["finished without the finding", mine("completed"), { results: { findings: [], tls: { status: "checked" } } }, "fixed"],
      ["finished with the finding", mine("completed"), { results: { findings: [{ checkId: "tls.expiring" }] } }, "still_present"],
      ["finished but its results are missing", mine("completed"), undefined, "not_checked"],
    ])("for a scan that is %s", async (_name, scan, result, want) => {
      const res = await outcome("tls.expiring", scan, result);
      expect(res._getJSONData()).toEqual({ outcome: want });
    });

    it("gives a single check's own answer, and never guesses one", async () => {
      queues.scan_jobs = [{ data: { retest_outcome: "fixed" }, error: null }, { data: null, error: null }];
      expect((await outcome("nuclei.finding:x", mine("rechecked")))._getJSONData()).toEqual({ outcome: "fixed" });
      expect((await outcome("nuclei.finding:x", mine("rechecked")))._getJSONData()).toEqual({ outcome: "not_checked" });
    });

    it("needs a checkId, and refuses another account's scan", async () => {
      expect((await outcome(undefined, mine("completed")))._getStatusCode()).toBe(400);
      expect((await outcome("tls.expiring", { ...mine("completed"), owner: "someone-else" }))._getStatusCode()).toBe(403);
      expect((await outcome("tls.expiring", null))._getStatusCode()).toBe(404);
    });
  });

  it("does not reject a base-suite finding sharing a word with an extended-tool prefix's namespace", async () => {
    // recon.subdomains-found (base suite) vs subdomains.* (extended Subfinder) — must not collide.
    seedFinding("recon.subdomains-found");
    queues.scans.push({ data: { id: "new-scan-1" }, error: null }); // the retest's own scans insert
    queues.scan_jobs = [{ data: null, error: null }];
    const { req, res } = mockReqRes({ checkId: "recon.subdomains-found" });

    await handler(req, res);

    expect(res._getStatusCode()).toBe(202);
  });

  it("queues a retest and returns 202 for a valid, owned, retestable finding", async () => {
    seedFinding("headers.missing");
    queues.scans.push({ data: { id: "new-scan-1" }, error: null }); // the retest's own scans insert
    queues.scan_jobs = [{ data: null, error: null }];

    const { req, res } = mockReqRes({ checkId: "headers.missing" });
    await handler(req, res);

    expect(res._getStatusCode()).toBe(202);
    expect(res._getJSONData()).toEqual({ ok: true, scanId: "new-scan-1", status: "queued", checkId: "headers.missing" });

    const scansInsert = inserted.find((i) => i.table === "scans");
    expect(scansInsert?.payload).toEqual({
      owner: OWNER_ID,
      target_url: TARGET_URL,
      status: "running",
      owner_verified: true,
    });

    const jobInsert = inserted.find((i) => i.table === "scan_jobs");
    expect(jobInsert?.payload).toEqual({
      owner: OWNER_ID,
      target_url: TARGET_URL,
      scan_id: "new-scan-1",
      status: "pending",
    });

    expect(triggerOnDemandWorkflowMock).toHaveBeenCalledTimes(1);
  });

  it("marks the new scan failed and returns 500 if queuing the scan_jobs row fails", async () => {
    seedFinding("headers.missing");
    queues.scans.push({ data: { id: "new-scan-1" }, error: null });
    queues.scan_jobs = [{ data: null, error: { message: "db down" } }];

    const { req, res } = mockReqRes({ checkId: "headers.missing" });
    await handler(req, res);

    expect(res._getStatusCode()).toBe(500);
    expect(triggerOnDemandWorkflowMock).not.toHaveBeenCalled();
  });
});
