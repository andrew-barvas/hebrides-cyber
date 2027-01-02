// A site's list of pages never to visit (leftOut.ts), through the worker's own loop.
import { beforeEach, describe, expect, it, vi } from "vitest";

const { executeScanMock } = vi.hoisted(() => ({ executeScanMock: vi.fn() }));
vi.mock("../lib/scanExecution", () => ({ executeScan: executeScanMock }));
vi.mock("../lib/email", async (orig) => ({ ...(await orig<typeof import("../lib/email")>()), sendEmail: vi.fn().mockResolvedValue({ ok: true }) }));
vi.mock("../lib/ownership", async (orig) => ({ ...(await orig<typeof import("../lib/ownership")>()), validateNoSsrf: async () => "ok", isDomainVerified: async () => true }));

import { currentLeftOut } from "../lib/leftOut";
import { memoryDb, type MemoryDb } from "../lib/threatWatch/testDb";
import { runOne } from "./run-queued-scan-jobs";

const SITE = "https://shop.test/";
function setup(): MemoryDb {
  return memoryDb({
    scan_jobs: [{ id: "job-1", owner: "o1", target_url: SITE, scan_id: "scan-1", scan_profile: null, status: "running", attempts: 0, run_after: null, retry_count: 0, no_auto_retry: false, scan_created_by_worker: false, failure_code: null, failure_notified_at: null, cancel_requested_at: null, retest_check_ids: null }],
    scans: [{ id: "scan-1", owner: "o1", target_url: SITE, status: "queued" }],
    subscriptions: [{ owner: "o1", plan: "tier_a", status: "active" }],
    users: [{ id: "o1", email: "owner@x.test", is_admin: false }],
    monitored_targets: [{ id: "t1", owner: "o1", target_url: SITE, never_visit: ["/admin"], never_visit_since: "2027-01-01T00:00:00Z" }],
    exposure_rechecks: [],
    threat_rechecks: [],
  });
}
const run = (d: MemoryDb) => runOne(d.client, d.rows("scan_jobs")[0] as never, "w1");

beforeEach(() => {
  executeScanMock.mockReset();
  for (const m of ["log", "warn", "error"] as const) vi.spyOn(console, m).mockImplementation(() => {});
});

describe("a site with a list", () => {
  it("is scanned held to it", async () => {
    let held: unknown;
    executeScanMock.mockImplementation(async () => {
      held = currentLeftOut();
      return { ok: true, score: 90 };
    });
    await run(setup());
    expect(held).toEqual({ host: "shop.test", paths: ["/admin"], since: "2027-01-01T00:00:00Z" });
    expect(currentLeftOut()).toBeUndefined();
  });

  it("isn't scanned at all while the list can't be read, and is tried again", async () => {
    const d = setup();
    d.fail({ table: "monitored_targets", op: "*", message: "down", code: "57014" } as never);
    expect(await run(d)).toBe(false);
    expect(executeScanMock).not.toHaveBeenCalled();
    expect(d.rows("scan_jobs")[0]).toMatchObject({ status: "pending", retry_count: 1 });
  });
});
