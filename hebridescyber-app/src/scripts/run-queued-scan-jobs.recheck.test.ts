// A KEV recheck (E-79) is a narrowed look at one host, not the site's scan: the
// worker must only read versions, and record which scan it was. "Check it's fixed"
// is the same.
import { beforeEach, describe, expect, it, vi } from "vitest";

const { executeScanMock, recheckMock } = vi.hoisted(() => ({ executeScanMock: vi.fn(), recheckMock: vi.fn() }));
vi.mock("../lib/scanExecution", () => ({ executeScan: executeScanMock }));
vi.mock("../lib/versionRecheck", () => ({ executeVersionRecheck: recheckMock }));
vi.mock("../lib/ownership", async (orig) => ({ ...(await orig<typeof import("../lib/ownership")>()), validateNoSsrf: vi.fn(async () => {}), isDomainVerified: vi.fn(async () => true) }));

import { recheckScanConfig } from "../lib/kevRecheck/plan";
import { recheckScanConfig as threatRecheckScanConfig } from "../lib/threatWatch/safeChecks";
import { memoryDb } from "../lib/threatWatch/testDb";
import { runOne } from "./run-queued-scan-jobs";

const JOB = { id: "job-1", owner: "o1", target_url: "https://shop.test/", scan_id: null, scan_profile: "exposure" };
const TABLES = {
  scan_jobs: [{ ...JOB, status: "running" }],
  subscriptions: [{ owner: "o1", plan: "pro", status: "active" }],
  users: [{ id: "o1", is_admin: false }],
};
const db = (recheck: Record<string, unknown> | null) =>
  memoryDb({
    ...TABLES,
    exposure_rechecks: recheck ? [{ id: "rc-1", owner: "o1", reason: "kev", scan_job_id: "job-1", scan_id: null, ...recheck }] : [],
  });

beforeEach(() => {
  executeScanMock.mockReset();
  executeScanMock.mockResolvedValue({ ok: true, score: 80 });
  recheckMock.mockReset();
  recheckMock.mockResolvedValue({ ok: true });
  vi.spyOn(console, "log").mockImplementation(() => {});
});

describe("runOne with a KEV recheck", () => {
  it("reads versions with only the recheck's checks, and never runs the site's scan", async () => {
    expect(await runOne(db({ status: "queued" }).client, JOB)).toBe(true);
    expect(recheckMock).toHaveBeenCalledTimes(1);
    expect(executeScanMock).not.toHaveBeenCalled();
    expect(recheckMock.mock.calls[0][4]).toEqual(recheckScanConfig());
  });

  it("records the scan on the recheck before the scan runs, so it never passes for the site's own scan", async () => {
    const d = db({ status: "queued" });
    let seen: unknown = null;
    recheckMock.mockImplementation(async (_client, scanId) => {
      seen = d.rows("exposure_rechecks")[0].scan_id;
      expect(seen).toBe(scanId);
      return { ok: true };
    });
    await runOne(d.client, JOB);
    expect(seen).toBeTruthy();
  });

  it("treats a job that runs after its recheck timed out the same way", async () => {
    const d = db({ status: "failed" });
    await runOne(d.client, JOB);
    expect(recheckMock.mock.calls[0][4]).toEqual(recheckScanConfig());
    expect(d.rows("exposure_rechecks")[0].scan_id).toBeTruthy();
  });

  it("doesn't scan at all when it can't tell whether the job is a recheck", async () => {
    const d = db({ status: "queued" });
    d.fail({ table: "exposure_rechecks", op: "select", message: "timeout" });
    await expect(runOne(d.client, JOB)).rejects.toThrow("Could not read KEV rechecks: timeout");
    expect(recheckMock).not.toHaveBeenCalled();
  });

  it("doesn't scan when it can't record the scan on the recheck", async () => {
    const d = db({ status: "queued" });
    d.fail({ table: "exposure_rechecks", op: "update", message: "timeout" });
    vi.spyOn(console, "error").mockImplementation(() => {});
    expect(await runOne(d.client, JOB)).toBe(false);
    expect(recheckMock).not.toHaveBeenCalled();
    expect(d.rows("scans")[0]).toMatchObject({ status: "failed", error_detail: "Could not link the KEV recheck to its scan: timeout" });
    expect(d.rows("scan_jobs")[0]).toMatchObject({ status: "failed" });
  });

  it("never runs a customer's \"Check it's fixed\" as a scan of the site", async () => {
    const d = memoryDb({
      ...TABLES,
      threat_rechecks: [{ id: "tr-1", owner: "o1", scan_job_id: "job-1", checks: ["builtin.web-version"], status: "queued" }],
      tool_kill_switches: [],
    });
    expect(await runOne(d.client, JOB)).toBe(true);
    expect(executeScanMock).not.toHaveBeenCalled();
    expect(recheckMock.mock.calls[0][4]).toEqual(threatRecheckScanConfig(["builtin.web-version"]));
    expect(d.rows("scan_jobs")[0]).toMatchObject({ status: "completed" });
  });

  it("fails the job when the recheck fails", async () => {
    recheckMock.mockResolvedValue({ ok: false, error: "Could not save the versions read: timeout" });
    vi.spyOn(console, "error").mockImplementation(() => {});
    const d = db({ status: "queued" });
    expect(await runOne(d.client, JOB)).toBe(false);
    expect(d.rows("scan_jobs")[0]).toMatchObject({ status: "failed", last_error: "Could not save the versions read: timeout" });
  });

  it("leaves an ordinary exposure scan in full", async () => {
    await runOne(db(null).client, JOB);
    expect(executeScanMock.mock.calls[0][4]).toEqual({ profile: "exposure", toolOverrides: undefined, leaveFailureToCaller: true, skipAi: false });
  });
});
