// A KEV recheck (E-79) is a narrowed look at one host, not the site's scan: the
// worker must run it narrowed and quiet, and record which scan it was.
import { beforeEach, describe, expect, it, vi } from "vitest";

const { executeScanMock } = vi.hoisted(() => ({ executeScanMock: vi.fn() }));
vi.mock("../lib/scanExecution", () => ({ executeScan: executeScanMock }));
vi.mock("../lib/ownership", async (orig) => ({ ...(await orig<typeof import("../lib/ownership")>()), validateNoSsrf: vi.fn(async () => {}), isDomainVerified: vi.fn(async () => true) }));

import { recheckScanConfig } from "../lib/kevRecheck/plan";
import { memoryDb } from "../lib/threatWatch/testDb";
import { runOne } from "./run-queued-scan-jobs";

const JOB = { id: "job-1", owner: "o1", target_url: "https://shop.test/", scan_id: null, scan_profile: "exposure" };
const db = (recheck: Record<string, unknown> | null) =>
  memoryDb({
    scan_jobs: [{ ...JOB, status: "running" }],
    subscriptions: [{ owner: "o1", plan: "pro", status: "active" }],
    users: [{ id: "o1", is_admin: false }],
    exposure_rechecks: recheck ? [{ id: "rc-1", owner: "o1", reason: "kev", scan_job_id: "job-1", scan_id: null, ...recheck }] : [],
  });

beforeEach(() => {
  executeScanMock.mockReset();
  executeScanMock.mockResolvedValue({ ok: true, score: 80 });
  vi.spyOn(console, "log").mockImplementation(() => {});
});

describe("runOne with a KEV recheck", () => {
  it("runs it quietly with only the recheck's checks", async () => {
    expect(await runOne(db({ status: "queued" }).client, JOB)).toBe(true);
    expect(executeScanMock).toHaveBeenCalledTimes(1);
    expect(executeScanMock.mock.calls[0][4]).toEqual({ ...recheckScanConfig(), quiet: true });
  });

  it("records the scan on the recheck before the scan runs, so it never passes for the site's own scan", async () => {
    const d = db({ status: "queued" });
    let seen: unknown = null;
    executeScanMock.mockImplementation(async (_client, scanId) => {
      seen = d.rows("exposure_rechecks")[0].scan_id;
      expect(seen).toBe(scanId);
      return { ok: true, score: 80 };
    });
    await runOne(d.client, JOB);
    expect(seen).toBeTruthy();
  });

  it("treats a job that runs after its recheck timed out the same way", async () => {
    const d = db({ status: "failed" });
    await runOne(d.client, JOB);
    expect(executeScanMock.mock.calls[0][4]).toEqual({ ...recheckScanConfig(), quiet: true });
    expect(d.rows("exposure_rechecks")[0].scan_id).toBeTruthy();
  });

  it("doesn't scan at all when it can't tell whether the job is a recheck", async () => {
    const d = db({ status: "queued" });
    d.fail({ table: "exposure_rechecks", op: "select", message: "timeout" });
    await expect(runOne(d.client, JOB)).rejects.toThrow("Could not read KEV rechecks: timeout");
    expect(executeScanMock).not.toHaveBeenCalled();
  });

  it("doesn't scan when it can't record the scan on the recheck", async () => {
    const d = db({ status: "queued" });
    d.fail({ table: "exposure_rechecks", op: "update", message: "timeout" });
    vi.spyOn(console, "error").mockImplementation(() => {});
    expect(await runOne(d.client, JOB)).toBe(false);
    expect(executeScanMock).not.toHaveBeenCalled();
    expect(d.rows("scans")[0]).toMatchObject({ status: "failed", error_detail: "Could not link the KEV recheck to its scan: timeout" });
    expect(d.rows("scan_jobs")[0]).toMatchObject({ status: "failed" });
  });

  it("leaves an ordinary exposure scan announced and in full", async () => {
    await runOne(db(null).client, JOB);
    expect(executeScanMock.mock.calls[0][4]).toEqual({ profile: "exposure", toolOverrides: undefined, quiet: false });
  });
});
