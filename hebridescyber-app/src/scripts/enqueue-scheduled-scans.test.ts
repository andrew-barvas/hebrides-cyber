// The daily enqueue must not mistake a recheck (Threat Watch or E-79) for the
// site's own scan, or that day's full scan is silently skipped.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { memoryDb, type MemoryDb } from "../lib/threatWatch/testDb";

const { state } = vi.hoisted(() => ({ state: { db: null as unknown, chosenError: null as { code: string; message: string } | null, realOwnership: false } }));
vi.mock("../lib/scriptSupabase", () => ({ createScriptSupabase: () => {
  const { client } = state.db as MemoryDb;
  // Fails only the read of migration 147's column.
  const failed: unknown = new Proxy({}, { get: (_t, key) => (key === "then" ? (done: (r: unknown) => void) => done({ data: null, error: state.chosenError }) : () => failed) });
  return {
    from: (table: string) => {
      const real = client.from(table);
      return new Proxy(real, { get: (t, key) => (key === "select" && state.chosenError ? (cols: string, ...rest: []) => (cols === "id, scan_every_days" ? failed : t.select(cols, ...rest)) : Reflect.get(t, key, t)) });
    },
    rpc: (...a: Parameters<typeof client.rpc>) => client.rpc(...a),
  };
} }));
vi.mock("../lib/ownership", async (original) => {
  const real = await original<typeof import("../lib/ownership")>();
  return { isDomainVerified: async (...a: Parameters<typeof real.isDomainVerified>) => (state.realOwnership ? real.isDomainVerified(...a) : true) };
});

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
  state.chosenError = null;
  state.realOwnership = false;
});

describe("enqueue-scheduled-scans and sites that aren't ours to test", () => {
  const verifications = [{ id: "v1", owner: "o1", domain: "shop.test", verified_at: "2026-12-01T00:00:00Z", expires_at: "2027-03-01T00:00:00Z" }];
  const assets = (ownership_mark: string | null) => [{ id: "a1", owner: "o1", kind: "web_host", asset_key: "shop.test", ownership_mark }];

  it.each([["excluded", 0], ["third_party", 0], ["ours", 1], [null, 1]])("a proved, monitored site marked %s gets %i scans", async (mark, jobs) => {
    state.realOwnership = true;
    vi.spyOn(console, "warn").mockImplementation(() => {});
    expect(await run({ users: [{ id: "o1", is_admin: false }], verifications, assets: assets(mark) })).toHaveLength(jobs);
  });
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

  it("still queues the site's scan while one finding is being rechecked", async () => {
    const job = { id: "job-f", owner: "o1", target_url: URL_, status: "pending", scan_id: "scan-f", retest_check_ids: ["nuclei.finding:x"], created_at: "2026-12-16T02:00:00Z" };
    expect((await run({ scan_jobs: [job] })).filter((j) => !j.retest_check_ids)).toHaveLength(1);
  });

  it("doesn't scan a site that is paused, and pauses one the plan no longer covers first", async () => {
    const t = (id: string, target_url: string, over = {}) => ({ id, owner: "o1", target_url, created_at: "2026-01-01T00:00:00Z", paused_at: null, scan_window_start: null, scan_window_end: null, scan_window_tz: null, ...over });
    const jobs = await run({
      subscriptions: [{ id: "sub1", owner: "o1", plan: "basic", status: "active" }],
      monitored_targets: [t("t1", URL_), t("t2", "https://second.test/", { created_at: "2026-02-01T00:00:00Z" })],
      users: [],
    });
    expect(jobs.map((j) => j.target_url)).toEqual([URL_]);
  });

  it("scans a daily site every night, and one set to weekly only when its week is up", async () => {
    const yesterday = scan("scan-1", "2026-12-15T03:20:00Z"); // 20 minutes later in the night than this run
    const site = { id: "t1", owner: "o1", target_url: URL_, scan_window_start: null, scan_window_end: null, scan_window_tz: null };
    expect(await run({ scans: [yesterday] })).toHaveLength(1);
    expect(await run({ scans: [yesterday], monitored_targets: [{ ...site, scan_every_days: 7 }] })).toHaveLength(0);
    expect(await run({ scans: [scan("scan-1", "2026-12-09T03:20:00Z")], monitored_targets: [{ ...site, scan_every_days: 7 }] })).toHaveLength(1);
  });

  it("doesn't scan again when a second nightly run starts hours after the first", async () => {
    expect(await run({ scans: [scan("scan-1", "2026-12-15T20:00:00Z")] })).toHaveLength(0);
  });

  it("keeps to the plan's schedule before migration 147, and stops on any other failure to read the choice", async () => {
    state.chosenError = { code: "42703", message: "column does not exist" };
    expect(await run({})).toHaveLength(1);
    state.chosenError = { code: "XX000", message: "down" };
    vi.spyOn(console, "error").mockImplementation(() => {});
    const exit = vi.spyOn(process, "exit").mockImplementation((() => undefined) as never);
    state.db = memoryDb({ subscriptions: [{ id: "sub1", owner: "o1", plan: "pro", status: "active" }], monitored_targets: [{ id: "t1", owner: "o1", target_url: URL_ }], scans: [FULL], scan_jobs: [] });
    vi.resetModules();
    await import("./enqueue-scheduled-scans");
    await vi.waitFor(() => expect(exit).toHaveBeenCalledWith(1));
    expect((state.db as MemoryDb).rows("scan_jobs")).toEqual([]);
  });

  // A scan starts minutes to hours after the run that queued it. The next
  // night's run once found it "not a day old yet" and skipped every other night.
  it.each(["2026-12-15T03:04:00Z", "2026-12-15T05:30:00Z"])("queues a daily site every night: last night's scan started at %s", async (started) => {
    expect(await run({ scans: [scan("last-night", started)] })).toHaveLength(1);
  });

  it("skips a site whose own scan is recent", async () => {
    expect(await run({ scans: [FULL, RECENT] })).toHaveLength(0);
  });
});

describe("enqueue-scheduled-scans and a failed payment", () => {
  const sub = (grace_until: string) => [
    { id: "sub1", owner: "o1", plan: "pro", status: "active", grace_until },
    { id: "sub2", owner: "o2", plan: "pro", status: "active", grace_until: null },
  ];

  it("scans until the grace period ends", async () => {
    expect(await run({ subscriptions: sub("2026-12-16T04:00:00Z") })).toHaveLength(1);
  });

  it("stops once it has, and marks the plan past due", async () => {
    expect(await run({ subscriptions: sub("2026-12-16T02:00:00Z") })).toHaveLength(0);
    expect((state.db as MemoryDb).rows("subscriptions").map((s) => s.status)).toEqual(["past_due", "active"]);
  });
});

describe("enqueue-scheduled-scans and a given plan's last day", () => {
  const sub = (plan_ends_on: string) => [{ id: "sub1", owner: "o1", plan: "pro", status: "active", source: "admin", plan_ends_on }, { id: "sub2", owner: "o2", plan: "pro", status: "active", source: "admin", plan_ends_on: null }];

  it("scans through the last day", async () => {
    expect(await run({ subscriptions: sub("2026-12-16") })).toHaveLength(1);
  });

  it("stops the day after, and ends the plan", async () => {
    expect(await run({ subscriptions: sub("2026-12-15") })).toHaveLength(0);
    expect((state.db as MemoryDb).rows("subscriptions").map((s) => s.status)).toEqual(["cancelled", "active"]);
  });
});

describe("enqueue-scheduled-scans and scan windows", () => {
  const site = (id: string, url: string, start: string | null, end: string | null) => ({ id, owner: "o1", target_url: url, scan_window_start: start, scan_window_end: end, scan_window_tz: "UTC" });
  const OPEN = site("t-open", "https://open.test/", "22:00:00", "06:00:00");
  const SHUT = site("t-shut", "https://shut.test/", "09:00:00", "17:00:00");
  const ANY = site("t-any", URL_, null, null);
  const urls = (jobs: Array<Record<string, unknown>>) => jobs.map((j) => j.target_url).sort();
  const argv = process.argv;
  afterEach(() => {
    process.argv = argv;
  });

  it("queues sites whose window is open, or that have none, at the nightly run", async () => {
    expect(urls(await run({ monitored_targets: [OPEN, SHUT, ANY] }))).toEqual(["https://open.test/", URL_]);
  });

  it("queues only sites with a window at the runs in between", async () => {
    process.argv = [...argv, "--windowed"];
    expect(urls(await run({ monitored_targets: [OPEN, SHUT, ANY] }))).toEqual(["https://open.test/"]);
  });

  it("doesn't let the start drift out of the window: 20 hours after last night's scan counts as due", async () => {
    const last = { ...scan("s1", "2026-12-15T07:00:00Z"), target_url: "https://open.test/" };
    expect(await run({ monitored_targets: [OPEN], scans: [last] })).toHaveLength(1);
  });

  it.each([
    ["doesn't start a failed scan again in the same window", "2026-12-15T22:05:00Z", 0],
    ["tries a failed scan again the next night", "2026-12-15T03:00:00Z", 1],
  ])("%s", async (_name, created_at, queued) => {
    const failed = { id: "job-f", owner: "o1", target_url: "https://open.test/", status: "failed", created_at };
    expect((await run({ monitored_targets: [OPEN], scan_jobs: [failed] })).filter((j) => j.id !== "job-f")).toHaveLength(queued);
  });

  it("gives an all-day window, looked at every hour, no slack", async () => {
    const allDay = site("t-all", "https://open.test/", "03:00:00", "02:59:00");
    const last = { ...scan("s1", "2026-12-15T07:00:00Z"), target_url: "https://open.test/" };
    expect(await run({ monitored_targets: [allDay], scans: [last] })).toHaveLength(0);
  });

  it("doesn't scan twice in one window", async () => {
    const last = { ...scan("s1", "2026-12-15T22:05:00Z"), target_url: "https://open.test/" };
    expect(await run({ monitored_targets: [OPEN], scans: [last] })).toHaveLength(0);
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
    expect(error).toHaveBeenCalledWith(expect.stringContaining("statement timeout"));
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

  it.each(["scan_jobs", "scans"])("queues no second scan of a site when its earlier %s can't be read", async (table) => {
    const { queued, log, error } = await runCapped(
      { subscriptions: [{ id: "sub1", owner: "o1", plan: "pro", status: "active" }], monitored_targets: [target(1, "o1")] },
      (db) => db.fail({ table, op: "select", message: "statement timeout" })
    );
    expect(queued).toEqual([]);
    expect(error).toHaveBeenCalledWith(expect.stringMatching(/t-00001.*statement timeout/));
    expect(JSON.stringify(error.mock.calls)).not.toContain("site-1.test");
    expect(log).toHaveBeenCalledWith(expect.stringContaining("1 unreadable"));
  });
});
