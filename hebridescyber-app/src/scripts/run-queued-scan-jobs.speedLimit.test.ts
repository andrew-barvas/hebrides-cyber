// @vitest-environment node
// The worker and a test with a speed limit: which runs are held to it, that one
// run at a time tests a system, and that lowering it stops a run. The gate, the
// watchdog and the reads are the real ones over an in-memory database; only the
// scan itself is faked, so nothing is ever sent.
import { beforeEach, describe, expect, it, vi } from "vitest";

const m = vi.hoisted(() => ({ scan: vi.fn() }));
vi.mock("../lib/activeTesting", async (orig) => ({ ...(await orig<typeof import("../lib/activeTesting")>()), activeTestingEnabled: () => true }));
vi.mock("../lib/scanExecution", () => ({ executeScan: m.scan }));
vi.mock("../lib/findingRecheck", () => ({ executeFindingRecheck: vi.fn() }));
vi.mock("../lib/email", async (orig) => ({ ...(await orig<typeof import("../lib/email")>()), sendEmail: async () => ({ ok: true }) }));
vi.mock("../lib/ownership", async (orig) => ({ ...(await orig<typeof import("../lib/ownership")>()), validateNoSsrf: async () => "ok", isDomainVerified: async () => true, isDomainVerifiedByOwner: async () => true }));

import { runOffensiveScan } from "../lib/offensiveWatchdog";
import { memoryDb, type MemoryDb } from "../lib/threatWatch/testDb";
import { currentHalt } from "../lib/toolHalt";
import { workQueue } from "./run-queued-scan-jobs";

const PAST = "2020-01-01T00:00:00Z";
const FUTURE = "2099-01-01T00:00:00Z";
type Row = Record<string, unknown>;
const JOB = { owner: "o1", scan_id: null, scan_profile: null, status: "pending", attempts: 0, run_after: null, retry_count: 0, no_auto_retry: false, scan_created_by_worker: false, failure_code: null, failure_notified_at: null, retest_check_ids: null, claimed_at: null, claimed_by: null };

function setup(profile: string, engagement: Row = {}, running: Row[] = []): MemoryDb {
  const d = memoryDb({
    scan_jobs: [{ ...JOB, id: "job-1", target_url: "https://shop.test/" }, ...running.map((r, i) => ({ ...JOB, id: `other-${i}`, status: "running", claimed_at: "2026-12-23T02:00:00Z", ...r }))],
    scans: [],
    subscriptions: [{ owner: "o1", plan: "tier_a", status: "active", notify_email: true }],
    users: [{ id: "o1", email: "owner@x.test", is_admin: false }],
    monitored_targets: [{ id: "t1", owner: "o1", target_url: "https://shop.test/", scan_profile: profile, scan_bundle_id: null, scan_window_start: null, scan_window_end: null, scan_window_tz: null }],
    engagements: [{ id: "eng-1", owner: "o1", state: "in_window", window_start: PAST, window_end: FUTURE, expires_at: FUTURE, scan_profile: "offensive", aborted_at: null, created_at: PAST, max_requests_per_second: 5, ...engagement }],
    engagement_scope_hosts: ["shop.test", "api.test"].map((host, i) => ({ id: `s${i}`, engagement_id: "eng-1", owner: "o1", host, included: true, removed_at: null })),
    offensive_scan_authorizations: ["shop.test", "api.test"].map((h, i) => ({ id: `a${i}`, owner: "o1", target_host: h, engagement_id: "eng-1", authorized_at: PAST, expires_at: FUTURE, revoked_at: null })),
  });
  d.functions.reset_stale_scan_jobs = () => 0;
  d.functions.claim_scan_job = () => {
    const next = d.rows("scan_jobs").find((j) => j.status === "pending" && (!j.run_after || Date.parse(j.run_after as string) <= clock));
    if (next) Object.assign(next, { status: "running", claimed_at: new Date(clock).toISOString(), claimed_by: "w1" });
    return next ? [next] : [];
  };
  return d;
}
let clock = 0;
let waited: (d: MemoryDb) => void;
const work = (d: MemoryDb) => workQueue(d.client, "w1", { now: () => clock, sleep: async (ms) => void ((clock += ms), waited(d)) });
const job = (d: MemoryDb) => d.rows("scan_jobs")[0];

beforeEach(() => {
  clock = Date.parse("2026-12-23T03:00:00Z");
  waited = () => {};
  m.scan.mockReset().mockResolvedValue({ ok: true, score: 90 });
  for (const k of ["log", "warn", "error"] as const) vi.spyOn(console, k).mockImplementation(() => {});
});

describe("the speed a run is held to", () => {
  const paceOf = async (d: MemoryDb) => {
    let pace: unknown = "not run";
    m.scan.mockImplementation(async () => {
      const p = currentHalt()?.pace;
      pace = p ? { perSecond: p.perSecond, engagementId: p.engagementId, hosts: ["shop.test", "API.test", "elsewhere.test"].filter((h) => p.covers(h)) } : null;
      return { ok: true, score: 90 };
    });
    await work(d);
    return pace;
  };
  const LIMITED = { perSecond: 5, engagementId: "eng-1", hosts: ["shop.test", "API.test"] };

  it("is the agreed one for the test itself, on every system in it", async () => {
    expect(await paceOf(setup("offensive"))).toEqual(LIMITED);
  });
  it("covers an ordinary scan that sends test input to a system while it is being tested", async () => {
    expect(await paceOf(setup("full"))).toEqual(LIMITED);
  });
  it("is none when none was agreed, or the test isn't on now", async () => {
    expect(await paceOf(setup("offensive", { max_requests_per_second: null }))).toBeNull();
    expect(await paceOf(setup("full", { window_start: "2098-01-01T00:00:00Z" }))).toBeNull();
    expect(await paceOf(setup("full", { state: "reported" }))).toBeNull();
  });
  it("stops the run before anything is sent when it can't be read", async () => {
    const d = setup("offensive");
    d.fail({ table: "engagements", op: "select", message: "down", after: 5 });
    await work(d);
    expect(m.scan).not.toHaveBeenCalled();
    expect(job(d).status).not.toBe("completed");
  });
});

describe("a limit changed while a run is under way", () => {
  const lowered = async (from: number | null, to: number | null) => {
    const d = setup("offensive", { max_requests_per_second: from });
    const run = runOffensiveScan(d.client, { id: "job-1", owner: "o1", target_url: "https://shop.test/" }, "s1", "eng-1", async () => {
      d.rows("engagements")[0].max_requests_per_second = to;
      const at = Date.now();
      while (!currentHalt()!.halted && Date.now() - at < 400) await new Promise((r) => setTimeout(r, 10));
      return currentHalt()!.reason;
    }, { intervalMs: 20 });
    return { reason: await run, d };
  };

  it("stops the run when it is lower, or new, and records why", async () => {
    for (const from of [5, null]) {
      const { reason, d } = await lowered(from, 2);
      expect(reason).toBe("a lower speed limit now applies");
      expect(d.rows("audit_logs").map((r) => [r.action, (r.metadata as Row).reason])).toEqual([["offensive_scan.halted", "speed_limit_lowered"]]);
    }
  });
  it("leaves it alone when it is the same", async () => {
    expect((await lowered(5, 5)).reason).toBeNull();
  });
});

describe("one run at a time in a test with a limit", () => {
  it("waits for a run on any system in the test, then goes ahead", async () => {
    const d = setup("offensive", {}, [{ target_url: "https://api.test/x" }]);
    waited = () => {
      expect(m.scan).not.toHaveBeenCalled();
      if (clock > Date.parse("2026-12-23T03:06:00Z")) d.rows("scan_jobs")[1].status = "completed";
    };
    await work(d);
    expect(m.scan).toHaveBeenCalledTimes(1);
    expect(job(d)).toMatchObject({ status: "completed", retry_count: 0 });
    expect(d.rows("scans")).toHaveLength(1);
  });

  it.each([
    ["it was claimed after this one", {}, { target_url: "https://api.test/", claimed_at: "2026-12-23T04:00:00Z" }],
    ["it is on a system outside the test", {}, { target_url: "https://elsewhere.test/" }],
    ["it is another account's", {}, { target_url: "https://api.test/", owner: "o2" }],
    ["there is no limit", { max_requests_per_second: null }, { target_url: "https://api.test/" }],
  ])("doesn't wait for another run when %s", async (_why, engagement, other) => {
    const d = setup("offensive", engagement, [other]);
    waited = () => expect.unreachable("it waited");
    await work(d);
    expect(m.scan).toHaveBeenCalledTimes(1);
  });

  it("waits when the limit can't be read and the account has another run going", async () => {
    const d = setup("safe", {}, [{ target_url: "https://api.test/" }]);
    d.fail({ table: "engagements", op: "select", message: "down" });
    await work(d);
    expect(m.scan).not.toHaveBeenCalled();
  });

  it("doesn't start when it can't tell whether another run is going", async () => {
    const d = setup("offensive", {}, []);
    d.fail({ table: "scan_jobs", op: "select", message: "down" });
    await work(d);
    expect(m.scan).not.toHaveBeenCalled();
  });
});
