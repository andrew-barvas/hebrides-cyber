// SC-20: a customer cancels a scan. Runs the worker's own loop against an
// in-memory database: a cancelled scan stops, stores nothing, isn't tried
// again and sends no "scan failed" email.
import { beforeEach, describe, expect, it, vi } from "vitest";

const { executeScanMock, sendEmailMock } = vi.hoisted(() => ({ executeScanMock: vi.fn(), sendEmailMock: vi.fn() }));
vi.mock("../lib/scanExecution", () => ({ executeScan: executeScanMock }));
vi.mock("../lib/email", async (orig) => ({ ...(await orig<typeof import("../lib/email")>()), sendEmail: sendEmailMock }));
vi.mock("../lib/ownership", async (orig) => ({ ...(await orig<typeof import("../lib/ownership")>()), validateNoSsrf: async () => "ok", isDomainVerified: async () => true }));
vi.mock("../lib/scanCancel", async (orig) => ({ ...(await orig<typeof import("../lib/scanCancel")>()), CANCEL_POLL_MS: 5 }));

import { requestCancel } from "../lib/scanCancel";
import { assertNotHalted } from "../lib/toolHalt";
import { memoryDb, type MemoryDb } from "../lib/threatWatch/testDb";
import { workQueue } from "./run-queued-scan-jobs";

const SITE = "https://shop.test/";
const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));

function setup(job: Record<string, unknown> = {}): MemoryDb {
  const d = memoryDb({
    scan_jobs: [{ id: "job-1", owner: "o1", target_url: SITE, scan_id: "scan-1", scan_profile: null, status: "pending", attempts: 0, run_after: null, retry_count: 0, no_auto_retry: false, scan_created_by_worker: false, failure_code: null, failure_notified_at: null, cancel_requested_at: null, retest_check_ids: null, ...job }],
    scans: [{ id: "scan-1", owner: "o1", target_url: SITE, status: "queued" }],
    subscriptions: [{ owner: "o1", plan: "tier_a", status: "active", notify_email: true }],
    users: [{ id: "o1", email: "owner@x.test", is_admin: false }],
    monitored_targets: [],
    exposure_rechecks: [],
    threat_rechecks: [],
  });
  d.functions.reset_stale_scan_jobs = () => 0;
  d.functions.claim_scan_job = () => {
    const next = d.rows("scan_jobs").find((j) => j.status === "pending");
    if (!next) return [];
    Object.assign(next, { status: "running" });
    return [next];
  };
  return d;
}

const work = (d: MemoryDb) => workQueue(d.client, "w1", { now: Date.now, sleep: async () => {} });

beforeEach(() => {
  executeScanMock.mockReset();
  sendEmailMock.mockReset().mockResolvedValue({ ok: true });
  for (const m of ["log", "warn", "error"] as const) vi.spyOn(console, m).mockImplementation(() => {});
});

describe("cancelling a scan", () => {
  it("stops one that is running, and saves nothing", async () => {
    const d = setup();
    executeScanMock.mockImplementation(async () => {
      expect(await requestCancel(d.client, "scan-1", new Date())).toBe("stopping");
      for (let i = 0; i < 200; i++) {
        await wait(5);
        try {
          assertNotHalted();
        } catch (err) {
          return { ok: false, error: (err as Error).message };
        }
      }
      return { ok: true, score: 90 };
    });
    await work(d);
    expect(d.rows("scan_jobs")[0]).toMatchObject({ status: "failed", failure_code: "cancelled", retry_count: 0 });
    expect(d.rows("scans")[0]).toMatchObject({ status: "failed" });
    expect(sendEmailMock).not.toHaveBeenCalled();
    expect(executeScanMock).toHaveBeenCalledTimes(1);
  });

  it("isn't tried again when the scan also failed for a temporary reason", async () => {
    const d = setup();
    executeScanMock.mockImplementation(async () => {
      await requestCancel(d.client, "scan-1", new Date());
      return { ok: false, error: "fetch failed" };
    });
    await work(d);
    expect(d.rows("scan_jobs")[0]).toMatchObject({ status: "failed", failure_code: "cancelled" });
    expect(executeScanMock).toHaveBeenCalledTimes(1);
  });

  it("keeps the results of a scan that finished first", async () => {
    const d = setup();
    executeScanMock.mockImplementation(async () => {
      await requestCancel(d.client, "scan-1", new Date());
      return { ok: true, score: 90 };
    });
    await work(d);
    expect(d.rows("scan_jobs")[0]).toMatchObject({ status: "completed" });
  });

  it("doesn't start one that was cancelled and then put back in the queue", async () => {
    const d = setup({ cancel_requested_at: "2026-12-25T10:00:00Z" });
    await work(d);
    expect(executeScanMock).not.toHaveBeenCalled();
    expect(d.rows("scan_jobs")[0]).toMatchObject({ status: "failed", failure_code: "cancelled" });
  });

  it("runs as normal when nobody cancels", async () => {
    const d = setup();
    executeScanMock.mockResolvedValue({ ok: true, score: 90 });
    await work(d);
    expect(d.rows("scan_jobs")[0]).toMatchObject({ status: "completed" });
  });
});
