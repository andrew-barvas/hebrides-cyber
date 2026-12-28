import { customerFailureText } from "@/lib/scanFailure";
import { describe, it, expect, vi, beforeEach } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const {
  authenticateApiRequestMock,
  checkRateLimitMock,
  isFreeTierExhaustedMock,
  validateNoSsrfMock,
  isDomainVerifiedMock,
  triggerOnDemandWorkflowMock,
} = vi.hoisted(() => ({
  authenticateApiRequestMock: vi.fn(),
  checkRateLimitMock: vi.fn(),
  isFreeTierExhaustedMock: vi.fn(),
  validateNoSsrfMock: vi.fn(),
  isDomainVerifiedMock: vi.fn(),
  triggerOnDemandWorkflowMock: vi.fn(),
}));

// Records every from()/insert()/update()/select()/eq() call and resolves
// each table's chain from a per-table queue, consumed in call order — lets
// one test configure "the first .from('scans') call returns X, the second
// returns Y" to match run-scan.ts's re-use of the same table across a
// fetch-then-update sequence within a single request.
type QueueMap = Record<string, unknown[]>;
let queues: QueueMap = {};
let jobInserts: unknown[] = [];

function makeBuilder(table: string) {
  const next = () => Promise.resolve(queues[table]?.shift() ?? { data: null, error: null });
  const builder: Record<string, unknown> = {
    select: () => builder,
    insert: (row: unknown) => {
      if (table === "scan_jobs") jobInserts.push(row);
      return builder;
    },
    update: () => builder,
    eq: () => builder,
    in: () => builder,
    gt: () => builder,
    order: () => builder,
    limit: () => builder,
    single: next,
    maybeSingle: next,
    then: (resolve: (v: unknown) => void) => next().then(resolve),
  };
  return builder;
}

vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: authenticateApiRequestMock,
  supabaseAdmin: { from: (table: string) => makeBuilder(table) },
}));

vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: checkRateLimitMock }));

vi.mock("@/lib/freeTier", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/freeTier")>();
  return { ...actual, isFreeTierExhausted: isFreeTierExhaustedMock };
});

vi.mock("@/lib/ownership", () => ({
  validateNoSsrf: validateNoSsrfMock,
  isDomainVerified: isDomainVerifiedMock,
}));

vi.mock("@/lib/onDemandScanTrigger", () => ({ triggerOnDemandWorkflow: triggerOnDemandWorkflowMock }));

import handler from "@/pages/api/run-scan";
import { FREE_TIER_EXHAUSTED_MESSAGE } from "@/lib/freeTier";

function mockReqRes(body: Record<string, unknown> = {}) {
  return createMocks<NextApiRequest, NextApiResponse>({ method: "POST", body });
}

describe("POST /api/run-scan", () => {
  beforeEach(() => {
    jobInserts = [];
    queues = {};
    authenticateApiRequestMock.mockReset();
    checkRateLimitMock.mockReset().mockResolvedValue({ allowed: true });
    isFreeTierExhaustedMock.mockReset().mockResolvedValue(false);
    validateNoSsrfMock.mockReset().mockResolvedValue(undefined);
    isDomainVerifiedMock.mockReset().mockResolvedValue(true);
    triggerOnDemandWorkflowMock.mockReset().mockResolvedValue(undefined);
  });

  it("rejects non-POST methods with 405", async () => {
    const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method: "GET" });
    await handler(req, res);
    expect(res._getStatusCode()).toBe(405);
  });

  it("returns 401 when not authenticated", async () => {
    authenticateApiRequestMock.mockResolvedValue(null);
    const { req, res } = mockReqRes({ targetUrl: "https://example.com" });
    await handler(req, res);
    expect(res._getStatusCode()).toBe(401);
  });

  it("returns 403 for an API-key caller (session-only route)", async () => {
    authenticateApiRequestMock.mockResolvedValue({ ownerId: "owner-1", via: "key" });
    const { req, res } = mockReqRes({ targetUrl: "https://example.com" });
    await handler(req, res);
    expect(res._getStatusCode()).toBe(403);
  });

  it("returns 429 with Retry-After when rate limited", async () => {
    authenticateApiRequestMock.mockResolvedValue({ ownerId: "owner-1", via: "session" });
    checkRateLimitMock.mockResolvedValue({ allowed: false, retryAfterSeconds: 42 });
    const { req, res } = mockReqRes({ targetUrl: "https://example.com" });
    await handler(req, res);
    expect(res._getStatusCode()).toBe(429);
    expect(res.getHeader("Retry-After")).toBe("42");
  });

  describe("step 1 — create a scan", () => {
    beforeEach(() => {
      authenticateApiRequestMock.mockResolvedValue({ ownerId: "owner-1", via: "session" });
    });

    it("returns 400 when targetUrl is missing", async () => {
      const { req, res } = mockReqRes({});
      await handler(req, res);
      expect(res._getStatusCode()).toBe(400);
    });

    it("returns 402 when the free tier is exhausted", async () => {
      isFreeTierExhaustedMock.mockResolvedValue(true);
      const { req, res } = mockReqRes({ targetUrl: "https://example.com" });
      await handler(req, res);
      expect(res._getStatusCode()).toBe(402);
      expect(res._getJSONData()).toEqual({ error: FREE_TIER_EXHAUSTED_MESSAGE, code: "free_tier_exhausted" });
    });

    it("starts nothing when it can't tell whether a scan is already running", async () => {
      queues.scans = [{ data: null, error: { message: "down" } }];
      const { req, res } = mockReqRes({ targetUrl: "https://example.com" });
      await handler(req, res);
      expect(res._getStatusCode()).toBe(500);
      expect(checkRateLimitMock).not.toHaveBeenCalled();
    });

    it("returns 500, not 'subscribe', when the plan can't be read", async () => {
      isFreeTierExhaustedMock.mockRejectedValue(new Error("connection reset"));
      const { req, res } = mockReqRes({ targetUrl: "https://example.com" });
      await handler(req, res);
      expect(res._getStatusCode()).toBe(500);
      expect(res._getData()).not.toContain("connection reset");
    });

    it("returns 400 when the target fails SSRF validation", async () => {
      validateNoSsrfMock.mockRejectedValue(new Error("resolves to a private IP"));
      const { req, res } = mockReqRes({ targetUrl: "http://169.254.169.254/" });
      await handler(req, res);
      expect(res._getStatusCode()).toBe(400);
      expect((res._getJSONData() as { error: string }).error).toContain("resolves to a private IP");
    });

    it("returns 500 when the insert fails", async () => {
      // First scans query is the dedupe lookup (no in-flight scan), then the insert.
      queues.scans = [{ data: null, error: null }, { data: null, error: { message: "db down" } }];
      const { req, res } = mockReqRes({ targetUrl: "https://example.com" });
      await handler(req, res);
      expect(res._getStatusCode()).toBe(500);
    });

    it("creates the scan and returns a proof token on success", async () => {
      // Dedupe lookup finds nothing, then the insert returns the new row.
      queues.scans = [{ data: null, error: null }, { data: { id: "new-scan-id" }, error: null }];
      const { req, res } = mockReqRes({ targetUrl: "https://example.com" });

      await handler(req, res);

      expect(res._getStatusCode()).toBe(200);
      const body = res._getJSONData() as { scanId: string; status: string; proofToken: string };
      expect(body.scanId).toBe("new-scan-id");
      expect(body.status).toBe("awaiting_verification");
      expect(body.proofToken).toMatch(/^[0-9a-f]{32}$/);
    });

    // Regression: with the pipeline briefly down, repeated "Run scan" clicks
    // on the same URL each created a fresh scan, piling up dozens that all
    // executed at once when the queue drained.
    it("reuses an in-flight scan for the same target instead of creating a duplicate", async () => {
      queues.scans = [{ data: { id: "existing-scan", proof_token: "abc123", status: "running" }, error: null }];
      const { req, res } = mockReqRes({ targetUrl: "https://example.com" });

      await handler(req, res);

      expect(res._getStatusCode()).toBe(200);
      const body = res._getJSONData() as { scanId: string; status: string; deduped: boolean; proofToken: string };
      expect(body).toMatchObject({ scanId: "existing-scan", status: "running", deduped: true, proofToken: "abc123" });
      // It must not have gone on to rate-limit, check free tier, or insert.
      expect(checkRateLimitMock).not.toHaveBeenCalled();
      expect(isFreeTierExhaustedMock).not.toHaveBeenCalled();
    });

    it("re-offers verification for an in-flight scan still pending", async () => {
      queues.scans = [{ data: { id: "pending-scan", proof_token: "def456", status: "pending" }, error: null }];
      const { req, res } = mockReqRes({ targetUrl: "https://example.com" });

      await handler(req, res);

      expect((res._getJSONData() as { status: string }).status).toBe("awaiting_verification");
    });
  });

  describe("step 2 — verify and run", () => {
    beforeEach(() => {
      authenticateApiRequestMock.mockResolvedValue({ ownerId: "owner-1", via: "session" });
    });

    it("answers 500, not 'not found', when the scan can't be read", async () => {
      vi.spyOn(console, "error").mockImplementation(() => {});
      queues.scans = [{ data: null, error: { message: "down" } }];
      const { req, res } = mockReqRes({ scanId: "s1" });
      await handler(req, res);
      expect(res._getStatusCode()).toBe(500);
    });

    it("returns 404 when the scan does not exist", async () => {
      queues.scans = [{ data: null, error: null }];
      const { req, res } = mockReqRes({ scanId: "missing" });
      await handler(req, res);
      expect(res._getStatusCode()).toBe(404);
    });

    it("returns 403 when the caller does not own the scan", async () => {
      queues.scans = [{ data: { id: "scan-1", owner: "someone-else", target_url: "https://example.com", status: "pending" }, error: null }];
      const { req, res } = mockReqRes({ scanId: "scan-1" });
      await handler(req, res);
      expect(res._getStatusCode()).toBe(403);
    });

    // Regression test for a real production bug: the dashboard polls this
    // route with { scanId } every 4s for up to ~3 minutes while a scan is
    // running (see startScan() in src/app/dashboard/page.tsx) — up to 45
    // calls, all against a MAX_REQUESTS=10/hr limiter. When the rate-limit
    // check covered the whole handler, a scan's own status polling
    // exhausted the limit before the scan finished, and the user saw
    // "Rate limit exceeded" on a request that only asked "is it done yet."
    it("never rate-limits step 2 (status polling), even when the limiter would deny a new scan", async () => {
      checkRateLimitMock.mockResolvedValue({ allowed: false, retryAfterSeconds: 42 });
      queues.scans = [{ data: { id: "scan-1", owner: "owner-1", target_url: "https://example.com", status: "running" }, error: null }];
      const { req, res } = mockReqRes({ scanId: "scan-1" });

      await handler(req, res);

      expect(res._getStatusCode()).toBe(202);
      expect(res._getStatusCode()).not.toBe(429);
    });

    it("replays a cached result for an already-completed scan without re-verifying or re-queuing", async () => {
      queues.scans = [{ data: { id: "scan-1", owner: "owner-1", target_url: "https://example.com", status: "completed" }, error: null }];
      queues.scan_results = [{ data: { score: 87, summary: { findingsCount: 3 } }, error: null }];
      const { req, res } = mockReqRes({ scanId: "scan-1" });

      await handler(req, res);

      expect(res._getStatusCode()).toBe(200);
      expect(res._getJSONData()).toEqual({ ok: true, scanId: "scan-1", status: "completed", score: 87, summary: { findingsCount: 3 } });
      expect(isDomainVerifiedMock).not.toHaveBeenCalled();
      expect(triggerOnDemandWorkflowMock).not.toHaveBeenCalled();
    });

    it("reports a failed scan as ok:false without re-queuing", async () => {
      queues.scans = [{ data: { id: "scan-1", owner: "owner-1", target_url: "https://example.com", status: "failed" }, error: null }];
      const { req, res } = mockReqRes({ scanId: "scan-1" });

      await handler(req, res);

      expect(res._getStatusCode()).toBe(200);
      expect(res._getJSONData()).toMatchObject({ ok: false, status: "failed" });
      expect(triggerOnDemandWorkflowMock).not.toHaveBeenCalled();
    });

    it("falls back to a generic message when no scan_jobs row has a failure code", async () => {
      queues.scans = [{ data: { id: "scan-1", owner: "owner-1", target_url: "https://example.com", status: "failed" }, error: null }];
      queues.scan_jobs = [{ data: null, error: null }];
      const { req, res } = mockReqRes({ scanId: "scan-1" });

      await handler(req, res);

      expect(res._getJSONData()).toMatchObject({ ok: false, status: "failed", error: customerFailureText(null) });
    });

    // The customer gets the reason in plain words, from scan_jobs.failure_code.
    // last_error is raw internal text and never leaves the server.
    it("says why the scan failed in plain words, without the raw error", async () => {
      queues.scans = [{ data: { id: "scan-1", owner: "owner-1", target_url: "https://example.com", status: "failed" }, error: null }];
      queues.scan_jobs = [{ data: { failure_code: "temporary", last_error: "target unreachable: ECONNREFUSED" }, error: null }];
      const { req, res } = mockReqRes({ scanId: "scan-1" });

      await handler(req, res);

      expect(res._getStatusCode()).toBe(200);
      expect(res._getJSONData()).toMatchObject({
        ok: false,
        status: "failed",
        error: customerFailureText("temporary"),
      });
    });

    it("returns 202 for a scan already running, without re-queuing", async () => {
      queues.scans = [{ data: { id: "scan-1", owner: "owner-1", target_url: "https://example.com", status: "running" }, error: null }];
      const { req, res } = mockReqRes({ scanId: "scan-1" });

      await handler(req, res);

      expect(res._getStatusCode()).toBe(202);
      expect(triggerOnDemandWorkflowMock).not.toHaveBeenCalled();
    });

    it("returns 401 domain_not_verified for a pending scan whose domain isn't verified", async () => {
      queues.scans = [{ data: { id: "scan-1", owner: "owner-1", target_url: "https://example.com", status: "pending" }, error: null }];
      isDomainVerifiedMock.mockResolvedValue(false);
      const { req, res } = mockReqRes({ scanId: "scan-1" });

      await handler(req, res);

      expect(res._getStatusCode()).toBe(401);
      expect((res._getJSONData() as { code: string }).code).toBe("domain_not_verified");
    });

    it("marks the scan failed and returns 400 when SSRF validation fails after verification", async () => {
      queues.scans = [{ data: { id: "scan-1", owner: "owner-1", target_url: "https://example.com", status: "pending" }, error: null }, {}];
      validateNoSsrfMock.mockRejectedValue(new Error("now resolves to a private IP"));
      const { req, res } = mockReqRes({ scanId: "scan-1" });

      await handler(req, res);

      expect(res._getStatusCode()).toBe(400);
    });

    it("returns 500 and marks the scan failed when queuing the scan job fails", async () => {
      queues.scans = [
        { data: { id: "scan-1", owner: "owner-1", target_url: "https://example.com", status: "pending" }, error: null },
        { data: [{ id: "scan-1" }], error: null }, // pending -> queued claim, won
        {}, // status -> failed update after the job insert fails
      ];
      queues.scan_jobs = [{ error: { message: "queue insert failed" } }];
      const { req, res } = mockReqRes({ scanId: "scan-1" });

      await handler(req, res);

      expect(res._getStatusCode()).toBe(500);
      expect(triggerOnDemandWorkflowMock).not.toHaveBeenCalled();
    });

    it("queues a passive scan that stays passive if the customer deletes it first", async () => {
      queues.scans = [
        { data: { id: "scan-1", owner: "owner-1", target_url: "https://example.com", status: "pending" }, error: null },
        { data: [{ id: "scan-1" }], error: null },
      ];
      queues.scan_jobs = [{ error: null }];
      const { req, res } = mockReqRes({ scanId: "scan-1" });
      await handler(req, res);
      expect(res._getStatusCode()).toBe(202);
      expect(jobInserts).toEqual([{ owner: "owner-1", target_url: "https://example.com", scan_id: "scan-1", scan_profile: "safe", status: "pending" }]);
    });

    // Regression: scans.status rejected 'queued' (until migration 050), the
    // claim's error was ignored, and the client was told "queued" while the
    // scan stayed pending with no job: "not started" for every scan.
    it("returns 500 without enqueuing when the pending → queued claim fails", async () => {
      queues.scans = [
        { data: { id: "scan-1", owner: "owner-1", target_url: "https://example.com", status: "pending" }, error: null },
        { data: null, error: { code: "23514", message: 'new row for relation "scans" violates check constraint "scans_status_check"' } },
      ];
      queues.scan_jobs = [{ error: null }];
      const consoleError = vi.spyOn(console, "error").mockImplementation(() => {});
      const { req, res } = mockReqRes({ scanId: "scan-1" });

      await handler(req, res);

      expect(res._getStatusCode()).toBe(500);
      expect(res._getJSONData()).toEqual({ code: "queue_failed", error: "Couldn't queue the scan." });
      // The constraint name is the diagnostic — it must reach the server log, never the browser.
      expect(JSON.stringify(res._getJSONData())).not.toContain("scans_status_check");
      expect(consoleError).toHaveBeenCalledWith(expect.stringContaining("scans_status_check"));
      consoleError.mockRestore();
      expect(queues.scan_jobs).toHaveLength(1); // no job inserted
      expect(triggerOnDemandWorkflowMock).not.toHaveBeenCalled();
    });

    it("verifies, marks running, queues the job, and dispatches the workflow on the happy path", async () => {
      queues.scans = [
        { data: { id: "scan-1", owner: "owner-1", target_url: "https://example.com", status: "pending" }, error: null },
        { data: [{ id: "scan-1" }], error: null }, // pending -> queued claim, won
      ];
      queues.scan_jobs = [{ error: null }];
      const { req, res } = mockReqRes({ scanId: "scan-1" });

      await handler(req, res);

      expect(res._getStatusCode()).toBe(202);
      expect(res._getJSONData()).toMatchObject({ ok: true, scanId: "scan-1", status: "queued" });
      expect(triggerOnDemandWorkflowMock).toHaveBeenCalledTimes(1);
    });

    // Regression: two step-2 calls racing on the same pending scan both
    // enqueued a job, so the scan ran twice and left two scan_results rows —
    // the report then failed with "JSON object requested, multiple (or no)
    // rows returned". The loser of the conditional claim must not enqueue.
    it("does not enqueue a second job when another request already claimed the pending scan", async () => {
      queues.scans = [
        { data: { id: "scan-1", owner: "owner-1", target_url: "https://example.com", status: "pending" }, error: null },
        { data: [], error: null }, // claim lost: the row is no longer pending
      ];
      queues.scan_jobs = [{ error: null }];
      const { req, res } = mockReqRes({ scanId: "scan-1" });

      await handler(req, res);

      expect(res._getStatusCode()).toBe(202);
      expect(res._getJSONData()).toMatchObject({ ok: true, scanId: "scan-1", status: "queued" });
      expect(queues.scan_jobs).toHaveLength(1); // the job insert was never consumed
      expect(triggerOnDemandWorkflowMock).not.toHaveBeenCalled();
    });
  });

  it("returns 500 (not an unhandled rejection) when an unexpected error is thrown mid-request", async () => {
    authenticateApiRequestMock.mockRejectedValue(new Error("boom"));
    const { req, res } = mockReqRes({ targetUrl: "https://example.com" });

    await handler(req, res);

    expect(res._getStatusCode()).toBe(500);
    // The detail is for our logs: it can name tables and columns (CLAUDE.md rule 31).
    expect((res._getJSONData() as { error: string }).error).toBeTruthy();
    expect(res._getData()).not.toContain("boom");
  });
});
