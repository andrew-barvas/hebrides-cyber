import { describe, it, expect, vi, beforeEach } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { makeAdminSupabaseMock } from "./_supabaseQueueMock";

const { requestCancelMock, requireAdminMock, logAuditEventMock, triggerOnDemandWorkflowMock } = vi.hoisted(() => ({
  requestCancelMock: vi.fn(),
  requireAdminMock: vi.fn(),
  logAuditEventMock: vi.fn(),
  triggerOnDemandWorkflowMock: vi.fn().mockResolvedValue(true),
}));
const mock = makeAdminSupabaseMock();

vi.mock("@/lib/adminAuth", () => ({
  requireAdmin: requireAdminMock,
  supabaseAdmin: { from: (table: string) => mock.supabaseAdmin.from(table) },
}));

// What it does to a running scan is tested in src/lib/scanCancel.test.ts.
vi.mock("@/lib/scanCancel", () => ({ requestCancel: requestCancelMock }));
vi.mock("@/lib/audit", () => ({ logAuditEvent: logAuditEventMock }));
vi.mock("@/lib/onDemandScanTrigger", () => ({ triggerOnDemandWorkflow: triggerOnDemandWorkflowMock }));

import handler from "@/pages/api/admin/scans";

function mockReqRes(overrides: Partial<Parameters<typeof createMocks>[0]> = {}) {
  return createMocks<NextApiRequest, NextApiResponse>({ method: "GET", headers: { authorization: "Bearer t" }, ...overrides });
}

describe("/api/admin/scans", () => {
  beforeEach(() => {
    mock.reset();
    requireAdminMock.mockReset();
    logAuditEventMock.mockReset().mockResolvedValue(undefined);
    triggerOnDemandWorkflowMock.mockReset().mockResolvedValue(true);
  });

  it("returns 403 when the caller is not an admin", async () => {
    requireAdminMock.mockResolvedValue(null);
    const { req, res } = mockReqRes();
    await handler(req, res);
    expect(res._getStatusCode()).toBe(403);
  });

  describe("GET", () => {
    it("returns 500 when the scans query errors", async () => {
      requireAdminMock.mockResolvedValue("admin-1");
      mock.setQueues({ scans: [{ data: null, error: { message: "db down" } }] });
      const { req, res } = mockReqRes();
      await handler(req, res);
      expect(res._getStatusCode()).toBe(500);
    });

    it("enriches scans with owner email/company and flattens the joined scan_results", async () => {
      requireAdminMock.mockResolvedValue("admin-1");
      mock.setQueues({
        scans: [
          {
            data: [
              {
                id: "s1",
                owner: "u1",
                target_url: "https://example.com",
                status: "completed",
                created_at: "2026-01-01",
                owner_verified: true,
                job_id: "j1",
                error_detail: null,
                scan_results: [{ score: 87, summary: { findingsCount: 3 } }],
              },
            ],
            error: null,
          },
        ],
        users: [{ data: [{ id: "u1", email: "a@example.com", company_name: "Acme" }] }],
      });
      const { req, res } = mockReqRes();

      await handler(req, res);

      expect(res._getStatusCode()).toBe(200);
      const body = res._getJSONData() as { scans: Array<Record<string, unknown>> };
      expect(body.scans[0]).toMatchObject({
        id: "s1",
        ownerEmail: "a@example.com",
        ownerCompany: "Acme",
        score: 87,
        summary: { findingsCount: 3 },
      });
    });

    it("falls back to the raw owner id when no matching user profile is found", async () => {
      requireAdminMock.mockResolvedValue("admin-1");
      mock.setQueues({
        scans: [{ data: [{ id: "s1", owner: "orphan-owner", target_url: "https://x.com", status: "failed", created_at: "2026-01-01", owner_verified: false, job_id: null, error_detail: null, scan_results: [] }], error: null }],
        users: [{ data: [] }],
      });
      const { req, res } = mockReqRes();

      await handler(req, res);

      const body = res._getJSONData() as { scans: Array<{ ownerEmail: string; score: number | null }> };
      expect(body.scans[0].ownerEmail).toBe("orphan-owner");
      expect(body.scans[0].score).toBeNull();
    });

    it("surfaces error_detail for a failed scan so admins can see why it failed", async () => {
      requireAdminMock.mockResolvedValue("admin-1");
      mock.setQueues({
        scans: [
          {
            data: [
              {
                id: "s1",
                owner: "u1",
                target_url: "https://example.com",
                status: "failed",
                created_at: "2026-01-01",
                owner_verified: true,
                job_id: null,
                error_detail: "nuclei timed out after 120000ms",
                scan_results: [],
              },
            ],
            error: null,
          },
        ],
        users: [{ data: [{ id: "u1", email: "a@example.com", company_name: null }] }],
      });
      const { req, res } = mockReqRes();

      await handler(req, res);

      const body = res._getJSONData() as { scans: Array<{ errorDetail: string | null }> };
      expect(body.scans[0].errorDetail).toBe("nuclei timed out after 120000ms");
    });

    it("reports a null errorDetail when the column is null", async () => {
      requireAdminMock.mockResolvedValue("admin-1");
      mock.setQueues({
        scans: [{ data: [{ id: "s1", owner: "u1", target_url: "https://x.com", status: "completed", created_at: "2026-01-01", owner_verified: true, job_id: null, error_detail: null, scan_results: [] }], error: null }],
        users: [{ data: [{ id: "u1", email: "a@example.com", company_name: null }] }],
      });
      const { req, res } = mockReqRes();

      await handler(req, res);

      const body = res._getJSONData() as { scans: Array<{ errorDetail: string | null }> };
      expect(body.scans[0].errorDetail).toBeNull();
    });
  });

  describe("PATCH", () => {
    it("returns 400 when scanId or action is missing", async () => {
      requireAdminMock.mockResolvedValue("admin-1");
      const { req, res } = mockReqRes({ method: "PATCH", body: { scanId: "s1" } });
      await handler(req, res);
      expect(res._getStatusCode()).toBe(400);
    });

    it("returns 400 for an unknown action", async () => {
      requireAdminMock.mockResolvedValue("admin-1");
      const { req, res } = mockReqRes({ method: "PATCH", body: { scanId: "s1", action: "explode" } });
      await handler(req, res);
      expect(res._getStatusCode()).toBe(400);
    });

    it("cancel: asks the worker to stop, as a customer's cancel does, and logs an audit event", async () => {
      requireAdminMock.mockResolvedValue("admin-1");
      requestCancelMock.mockReset().mockResolvedValue("stopping");
      const { req, res } = mockReqRes({ method: "PATCH", body: { scanId: "s1", action: "cancel" } });

      await handler(req, res);

      expect(res._getStatusCode()).toBe(200);
      expect(requestCancelMock).toHaveBeenCalledWith(expect.anything(), "s1", expect.any(Date));
      expect(mock.updated).toEqual([]);
      expect(logAuditEventMock).toHaveBeenCalledWith(
        expect.anything(),
        expect.objectContaining({ action: "admin.scan_cancelled", resourceId: "s1", actorId: "admin-1" })
      );
    });

    it.each(["finished", "recheck"])("cancel: says so, and changes nothing, when it can't be (%s)", async (state) => {
      requireAdminMock.mockResolvedValue("admin-1");
      requestCancelMock.mockReset().mockResolvedValue(state);
      const { req, res } = mockReqRes({ method: "PATCH", body: { scanId: "s1", action: "cancel" } });
      await handler(req, res);
      expect(res._getStatusCode()).toBe(409);
      expect(mock.updated).toEqual([]);
      expect(logAuditEventMock).not.toHaveBeenCalled();
    });

    it("cancel: fails a scan that was never queued, and answers 500 when it can't tell", async () => {
      requireAdminMock.mockResolvedValue("admin-1");
      requestCancelMock.mockReset().mockResolvedValueOnce("unstarted").mockRejectedValueOnce(new Error("down"));
      const first = mockReqRes({ method: "PATCH", body: { scanId: "s1", action: "cancel" } });
      await handler(first.req, first.res);
      expect(first.res._getStatusCode()).toBe(200);
      expect(mock.updated).toEqual([{ table: "scans", payload: { status: "failed" } }]);
      const second = mockReqRes({ method: "PATCH", body: { scanId: "s1", action: "cancel" } });
      await handler(second.req, second.res);
      expect(second.res._getStatusCode()).toBe(500);
    });

    it("retry: re-queues the scan, resets its existing job, dispatches a runner, and logs an audit event", async () => {
      requireAdminMock.mockResolvedValue("admin-1");
      mock.setQueues({ scans: [{ error: null }], scan_jobs: [{ data: [{ id: "j1" }], error: null }] });
      const { req, res } = mockReqRes({ method: "PATCH", body: { scanId: "s1", action: "retry" } });

      await handler(req, res);

      expect(res._getStatusCode()).toBe(200);
      expect(mock.updated).toEqual([
        { table: "scans", payload: { status: "queued" } },
        { table: "scan_jobs", payload: { status: "pending", claimed_at: null, claimed_by: null, last_error: null, run_after: null, retry_count: 0, no_auto_retry: false, failure_code: null, cancel_requested_at: null } },
      ]);
      expect(mock.inserted).toEqual([]);
      expect(triggerOnDemandWorkflowMock).toHaveBeenCalledTimes(1);
      expect(logAuditEventMock).toHaveBeenCalledWith(
        expect.anything(),
        expect.objectContaining({ action: "admin.scan_retried" })
      );
    });

    it("retry: still works before migration 138 adds cancelling", async () => {
      requireAdminMock.mockResolvedValue("admin-1");
      mock.setQueues({ scans: [{ error: null }], scan_jobs: [{ data: null, error: { code: "PGRST204", message: "no column" } }, { data: [{ id: "j1" }], error: null }] });
      const { req, res } = mockReqRes({ method: "PATCH", body: { scanId: "s1", action: "retry" } });
      await handler(req, res);
      expect(res._getStatusCode()).toBe(200);
      expect(mock.inserted).toEqual([]);
    });

    it("retry: answers 500, and queues no second job, when the existing one can't be reset", async () => {
      requireAdminMock.mockResolvedValue("admin-1");
      mock.setQueues({ scans: [{ error: null }], scan_jobs: [{ data: null, error: { message: "timeout" } }] });
      const { req, res } = mockReqRes({ method: "PATCH", body: { scanId: "s1", action: "retry" } });

      await handler(req, res);

      expect(res._getStatusCode()).toBe(500);
      expect(mock.inserted).toEqual([]);
    });

    it("retry: refuses a site the customer has put off limits, and queues nothing", async () => {
      requireAdminMock.mockResolvedValue("admin-1");
      mock.setQueues({ scans: [{ data: { owner: "owner-9", target_url: "https://x.com" }, error: null }], assets: [{ data: { ownership_mark: "third_party" }, error: null }] });
      const { req, res } = mockReqRes({ method: "PATCH", body: { scanId: "s1", action: "retry" } });
      await handler(req, res);
      expect(res._getStatusCode()).toBe(409);
      expect(mock.updated).toEqual([]);
      expect(mock.inserted).toEqual([]);
      expect(triggerOnDemandWorkflowMock).not.toHaveBeenCalled();
    });

    // Regression: retry used to key on scans.job_id (a dead BullMQ column),
    // so a scan with no job ended up "queued" with nothing to pick it up.
    it("retry: enqueues a fresh job when the scan never had one", async () => {
      requireAdminMock.mockResolvedValue("admin-1");
      mock.setQueues({
        scans: [{ data: { owner: "owner-9", target_url: "https://x.com" }, error: null }, { error: null }],
        scan_jobs: [{ data: [], error: null }],
      });
      const { req, res } = mockReqRes({ method: "PATCH", body: { scanId: "s1", action: "retry" } });

      await handler(req, res);

      expect(res._getStatusCode()).toBe(200);
      expect(mock.inserted).toEqual([
        { table: "scan_jobs", payload: { owner: "owner-9", target_url: "https://x.com", scan_id: "s1", status: "pending" } },
      ]);
    });
  });

  it("rejects other methods with 405", async () => {
    requireAdminMock.mockResolvedValue("admin-1");
    const { req, res } = mockReqRes({ method: "DELETE" });
    await handler(req, res);
    expect(res._getStatusCode()).toBe(405);
  });
});
