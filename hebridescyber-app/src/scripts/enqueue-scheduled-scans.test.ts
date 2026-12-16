// The daily enqueue must not mistake a recheck (Threat Watch or E-79) for the
// site's own scan, or that day's full scan is silently skipped.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { memoryDb, type MemoryDb } from "../lib/threatWatch/testDb";

const { state } = vi.hoisted(() => ({ state: { db: null as unknown } }));
vi.mock("../lib/scriptSupabase", () => ({ createScriptSupabase: () => (state.db as MemoryDb).client }));
vi.mock("../lib/ownership", () => ({ isDomainVerified: async () => true }));

const NOW = new Date("2026-12-16T03:00:00Z");
const URL_ = "https://shop.test/";
const scan = (id: string, created_at: string) => ({ id, owner: "o1", target_url: URL_, status: "completed", created_at });
const FULL = scan("scan-full", "2026-11-01T03:00:00Z");
const RECENT = scan("scan-recent", "2026-12-16T01:00:00Z");

/** Runs the script (it runs on import) and returns the jobs it queued. */
async function run(seed: Record<string, Array<Record<string, unknown>>>) {
  const db = memoryDb({
    subscriptions: [{ owner: "o1", plan: "pro", status: "active" }],
    monitored_targets: [{ owner: "o1", target_url: URL_, scan_window_start: null, scan_window_end: null, scan_window_tz: null }],
    scans: [FULL],
    scan_jobs: [],
    ...seed,
  });
  state.db = db;
  const log = vi.spyOn(console, "log").mockImplementation(() => {});
  vi.resetModules();
  await import("./enqueue-scheduled-scans");
  await vi.waitFor(() => expect(log).toHaveBeenCalledWith(expect.stringContaining("Enqueued")));
  return db.rows("scan_jobs").filter((j) => j.scan_profile === undefined);
}

beforeEach(() => {
  vi.useFakeTimers({ now: NOW, toFake: ["Date"] });
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe("enqueue-scheduled-scans and KEV rechecks", () => {
  const recheck = { id: "rc-1", owner: "o1", scan_job_id: "job-rc", scan_id: "scan-recent", requested_at: "2026-12-16T00:30:00Z" };

  it("still queues the site's scan when the latest scan was only a recheck", async () => {
    expect(await run({ scans: [FULL, RECENT], exposure_rechecks: [recheck] })).toHaveLength(1);
  });

  it("still queues the site's scan while a recheck is waiting in the queue", async () => {
    const job = { id: "job-rc", owner: "o1", target_url: URL_, status: "pending", scan_profile: "exposure" };
    expect(await run({ scan_jobs: [job], exposure_rechecks: [{ ...recheck, scan_id: null }] })).toHaveLength(1);
  });

  it("skips a site whose own scan is recent", async () => {
    expect(await run({ scans: [FULL, RECENT] })).toHaveLength(0);
  });
});
