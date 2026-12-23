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
    subscriptions: [{ id: "sub1", owner: "o1", plan: "pro", status: "active" }],
    monitored_targets: [{ id: "t1", owner: "o1", target_url: URL_, scan_window_start: null, scan_window_end: null, scan_window_tz: null }],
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

describe("enqueue-scheduled-scans on accounts larger than one database answer", () => {
  const pad = (i: number) => String(i).padStart(5, "0");
  const target = (i: number, owner: string) => ({ id: `t-${pad(i)}`, owner, target_url: `https://site-${i}.test/`, scan_window_start: null, scan_window_end: null, scan_window_tz: null });

  /** Runs the script against a database that caps each answer at 1,000 rows. */
  async function runCapped(seed: Record<string, Array<Record<string, unknown>>>, prepare: (db: MemoryDb) => void = () => {}) {
    const db = memoryDb({ scans: [], scan_jobs: [], ...seed });
    db.maxRows = 1000;
    prepare(db);
    state.db = db;
    const log = vi.spyOn(console, "log").mockImplementation(() => {});
    const error = vi.spyOn(console, "error").mockImplementation(() => {});
    // The real exit() never returns, so nothing after it may run.
    const exit = vi.spyOn(process, "exit").mockImplementation((() => new Promise(() => {})) as never);
    vi.resetModules();
    await import("./enqueue-scheduled-scans");
    await vi.waitFor(() => expect(exit.mock.calls.length + log.mock.calls.length).toBeGreaterThan(0), { timeout: 50_000 });
    return { queued: db.rows("scan_jobs").map((j) => j.target_url as string), exit, log, error };
  }

  it("queues all 2,500 of 2,500 due sites", async () => {
    const { queued } = await runCapped({
      subscriptions: [{ id: "sub1", owner: "o1", plan: "pro", status: "active" }],
      monitored_targets: Array.from({ length: 2500 }, (_, i) => target(i, "o1")),
    });
    expect(queued).toHaveLength(2500);
    expect(new Set(queued).size).toBe(2500);
  }, 60_000);

  it("queues a site for each of 1,200 subscribers", async () => {
    const { queued } = await runCapped({
      subscriptions: Array.from({ length: 1200 }, (_, i) => ({ id: `sub-${pad(i)}`, owner: `o-${i}`, plan: "pro", status: "active" })),
      monitored_targets: Array.from({ length: 1200 }, (_, i) => target(i, `o-${i}`)),
    });
    expect(new Set(queued).size).toBe(1200);
  }, 60_000);

  it.each(["subscriptions", "monitored_targets"])("exits with an error and queues nothing when the second page of %s fails", async (table) => {
    const { queued, exit, log, error } = await runCapped(
      {
        subscriptions: Array.from({ length: 1100 }, (_, i) => ({ id: `sub-${pad(i)}`, owner: `o-${i}`, plan: "pro", status: "active" })),
        monitored_targets: Array.from({ length: 1100 }, (_, i) => target(i, "o-0")),
      },
      (db) => db.fail({ table, op: "select", message: "statement timeout", after: 1 })
    );
    expect(exit).toHaveBeenCalledWith(1);
    expect(error).toHaveBeenCalledWith(expect.any(String), "statement timeout");
    expect(log).not.toHaveBeenCalled();
    expect(queued).toEqual([]);
  }, 60_000);

  it("doesn't print the customer's site when a job can't be queued: Actions logs are public", async () => {
    const { error } = await runCapped(
      { subscriptions: [{ id: "sub1", owner: "o1", plan: "pro", status: "active" }], monitored_targets: [target(1, "o1")] },
      (db) => db.fail({ table: "scan_jobs", op: "insert", message: "insert failed" })
    );
    expect(error).toHaveBeenCalled();
    expect(JSON.stringify(error.mock.calls)).not.toContain("site-1.test");
  });
});
