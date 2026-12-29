// The worker and a customer's engagement: what runs, under which engagement, and
// what happens to the job when the engagement says no. The gate, the watchdog
// and the engagement reads are the real ones over an in-memory database; only
// the scan itself is faked, so nothing is ever sent.
import { beforeEach, describe, expect, it, vi } from "vitest";

const m = vi.hoisted(() => ({ on: true, scan: vi.fn(), recheck: vi.fn(), email: vi.fn(), offensive: vi.fn() }));
vi.mock("../lib/activeTesting", async (orig) => ({ ...(await orig<typeof import("../lib/activeTesting")>()), activeTestingEnabled: () => m.on }));
vi.mock("../lib/scanExecution", () => ({ executeScan: m.scan }));
vi.mock("../lib/findingRecheck", () => ({ executeFindingRecheck: m.recheck }));
vi.mock("../lib/email", async (orig) => ({ ...(await orig<typeof import("../lib/email")>()), sendEmail: m.email }));
vi.mock("../lib/ownership", async (orig) => ({ ...(await orig<typeof import("../lib/ownership")>()), validateNoSsrf: async () => "ok", isDomainVerified: async () => true, isDomainVerifiedByOwner: async () => true }));
vi.mock("../lib/offensiveWatchdog", async (orig) => {
  const real = await orig<typeof import("../lib/offensiveWatchdog")>();
  m.offensive.mockImplementation(real.runOffensiveScan);
  return { ...real, runOffensiveScan: m.offensive };
});

import { memoryDb, type MemoryDb } from "../lib/threatWatch/testDb";
import { currentHalt } from "../lib/toolHalt";
import { workQueue } from "./run-queued-scan-jobs";

const HOST = "shop.test";
const SITE = `https://${HOST}/`;
const PAST = "2020-01-01T00:00:00Z";
const FUTURE = "2099-01-01T00:00:00Z";
type Row = Record<string, unknown>;

const ENGAGEMENT = { id: "eng-1", owner: "o1", state: "in_window", window_start: PAST, window_end: FUTURE, expires_at: FUTURE, scan_profile: "offensive", aborted_at: null, created_at: PAST };
const LISTED = { id: "s1", engagement_id: "eng-1", owner: "o1", host: HOST, included: true, removed_at: null };
const SIGNED = { id: "a1", owner: "o1", target_host: HOST, engagement_id: "eng-1", authorized_at: PAST, expires_at: FUTURE, revoked_at: null };

function setup(profile: string, over: { engagement?: Row | null; listed?: Row; auth?: Row | null; job?: Row; tables?: Record<string, Row[]> } = {}): MemoryDb {
  const d = memoryDb({
    scan_jobs: [{ id: "job-1", owner: "o1", target_url: SITE, scan_id: null, scan_profile: null, status: "pending", attempts: 0, run_after: null, retry_count: 0, no_auto_retry: false, scan_created_by_worker: false, failure_code: null, failure_notified_at: null, retest_check_ids: null, ...over.job }],
    scans: over.job?.scan_id ? [{ id: over.job.scan_id, owner: "o1", target_url: SITE, status: "queued" }] : [],
    subscriptions: [{ owner: "o1", plan: "tier_a", status: "active", notify_email: true }],
    users: [{ id: "o1", email: "owner@x.test", is_admin: false }],
    monitored_targets: [{ id: "t1", owner: "o1", target_url: SITE, scan_profile: profile, scan_bundle_id: null, scan_window_start: null, scan_window_end: null, scan_window_tz: null }],
    engagements: over.engagement === null ? [] : [{ ...ENGAGEMENT, ...over.engagement }],
    engagement_scope_hosts: over.engagement === null ? [] : [{ ...LISTED, ...over.listed }],
    offensive_scan_authorizations: over.auth === null ? [] : [{ ...SIGNED, ...over.auth }],
    ...over.tables,
  });
  d.functions.reset_stale_scan_jobs = () => 0;
  d.functions.claim_scan_job = () => {
    const next = d.rows("scan_jobs").find((j) => j.status === "pending");
    if (next) Object.assign(next, { status: "running", attempts: (next.attempts as number) + 1 });
    return next ? [next] : [];
  };
  return d;
}
let clock = Date.parse("2026-12-23T03:00:00Z");
const work = (d: MemoryDb) => workQueue(d.client, "w1", { now: () => clock, sleep: async (ms) => void (clock += ms) });
const job = (d: MemoryDb) => d.rows("scan_jobs")[0];
const profiles = () => m.scan.mock.calls.map((c) => c[4].profile);
const audited = (d: MemoryDb) => d.rows("audit_logs").map((r) => r.action);

beforeEach(() => {
  m.on = true;
  vi.stubEnv("OFFENSIVE_REQUIRE_ENGAGEMENT", undefined);
  m.scan.mockReset().mockResolvedValue({ ok: true, score: 90 });
  m.recheck.mockReset().mockResolvedValue({ ok: true, outcome: "fixed" });
  m.email.mockReset().mockResolvedValue({ ok: true });
  m.offensive.mockClear();
  for (const k of ["log", "warn", "error"] as const) vi.spyOn(console, k).mockImplementation(() => {});
});

describe("an offensive job the gate allows", () => {
  it("runs once, under the engagement its authorisation was signed for", async () => {
    const d = setup("offensive");
    await work(d);
    expect(m.offensive).toHaveBeenCalledTimes(1);
    expect(m.offensive.mock.calls[0][3]).toBe("eng-1");
    expect(profiles()).toEqual(["offensive"]);
    expect(job(d).status).toBe("completed");
  });
});

describe("an offensive job an engagement refuses", () => {
  it.each([
    ["was stopped, which withdrew its authorisation", { engagement: { state: "aborted", aborted_at: "2026-12-01T00:00:00Z" }, auth: { revoked_at: "2026-12-01T00:00:00Z" } }],
    ["was stopped, and there is another authorisation from outside it", { engagement: { state: "aborted", aborted_at: "2026-12-01T00:00:00Z" }, auth: { engagement_id: null } }],
    ["has reached the end of its window", { engagement: { window_end: "2020-02-01T00:00:00Z" } }],
    ["is signed, but its authorisation has run out", { auth: { expires_at: "2020-02-01T00:00:00Z" } }],
    ["leaves the host out", { listed: { included: false } }],
    ["doesn't list the host", { listed: { host: "other.test" } }],
  ])("ends as stopped and scans nothing when the engagement %s", async (_why, over) => {
    const d = setup("offensive", over as Parameters<typeof setup>[1]);
    await work(d);
    expect(m.scan).not.toHaveBeenCalled();
    expect(m.offensive).not.toHaveBeenCalled();
    expect(job(d)).toMatchObject({ status: "failed", failure_code: "stopped", attempts: 1, retry_count: 0, no_auto_retry: true });
    expect(audited(d)).toContain("offensive_scan.refused");
    // The customer sees a failed scan and gets one email, in words that are true of a test that never began.
    expect(d.rows("scans")).toEqual([expect.objectContaining({ status: "failed", owner: "o1" })]);
    expect(m.email).toHaveBeenCalledTimes(1);
    const { html } = m.email.mock.calls[0][0] as { html: string };
    expect(html).toMatch(/won(?:'|&#39;)t restart on its own/);
    expect(html).not.toMatch(/before it finished|engagement_|authorization/);
  });

  it("ends when we can't tell whether an engagement covers the host", async () => {
    const d = setup("offensive", { auth: { engagement_id: null } });
    d.fail({ table: "engagement_scope_hosts", op: "select", message: "down" });
    await work(d);
    expect(m.scan).not.toHaveBeenCalled();
    expect(job(d)).toMatchObject({ status: "failed", failure_code: "stopped", retry_count: 0 });
  });

  it("isn't tried again by a later worker", async () => {
    const d = setup("offensive", { engagement: { state: "aborted" } });
    await work(d);
    await work(d);
    expect(job(d).attempts).toBe(1);
    expect(m.email).toHaveBeenCalledTimes(1);
  });
});

describe("an offensive job refused for another reason", () => {
  it.each([
    ["the plan isn't Tier A", { tables: { subscriptions: [{ owner: "o1", plan: "pro", status: "active", notify_email: true }] } }],
    ["the suite is switched off", { tables: { tool_kill_switches: [{ tool_name: "offensive.all", disabled: true }] } }],
    ["nothing was ever authorised", { engagement: null, auth: null }],
    ["the authorisation has no engagement", { engagement: null, auth: { engagement_id: null } }],
  ])("runs the passive scan instead when %s", async (_why, over) => {
    const d = setup("offensive", over as Parameters<typeof setup>[1]);
    await work(d);
    expect(m.offensive).not.toHaveBeenCalled();
    expect(profiles()).toEqual(["safe"]);
    expect(m.scan.mock.calls[0][4].toolOverrides).toBeUndefined();
    expect(job(d).status).toBe("completed");
  });
});

describe("an ordinary scan with tools that send test input", () => {
  const stopped = { engagement: { state: "aborted", aborted_at: "2026-12-01T00:00:00Z" } };
  const excluded = { listed: { included: false } };

  it.each([["the host is left out of an open engagement", excluded], ["the engagement was stopped", stopped]])("runs only the passive scan when %s", async (_why, over) => {
    const d = setup("full", over);
    await work(d);
    expect(profiles()).toEqual(["safe"]);
    expect(job(d).status).toBe("completed");
    expect(audited(d)).toContain("active_scan.refused");
  });

  it("runs only the passive scan when the engagement can't be read", async () => {
    const d = setup("api");
    d.fail({ table: "engagements", op: "select", message: "down" });
    await work(d);
    expect(profiles()).toEqual(["safe"]);
  });

  it("holds a bundle that adds one to a passive profile", async () => {
    const d = setup("full", { ...stopped, tables: { monitored_targets: [{ id: "t1", owner: "o1", target_url: SITE, scan_profile: "full", scan_bundle_id: "b1" }], scan_bundles: [{ id: "b1", base_profile: "safe", tool_overrides: { sqlmap: true } }] } });
    await work(d);
    expect(m.scan.mock.calls.map((c) => [c[4].profile, c[4].toolOverrides])).toEqual([["safe", undefined]]);
  });

  it("runs as chosen when no engagement holds the host", async () => {
    await work(setup("full"));
    await work(setup("full", { engagement: null }));
    expect(profiles()).toEqual(["full", "full"]);
  });

  it.each(["safe", "exposure"])("leaves a passive scan (%s) alone, whatever the engagement", async (profile) => {
    const d = setup(profile, stopped);
    d.fail({ table: "engagement_scope_hosts", op: "select", message: "down" });
    await work(d);
    expect(profiles()).toEqual([profile]);
    expect(audited(d)).not.toContain("active_scan.refused");
  });

  it("changes nothing at all while active testing is off", async () => {
    m.on = false;
    const d = setup("full", stopped);
    d.fail({ table: "engagement_scope_hosts", op: "select", message: "down" });
    await work(d);
    expect(profiles()).toEqual(["full"]);
  });
});

describe("rechecking one finding", () => {
  const recheck = (profile: string, over: Parameters<typeof setup>[1] = {}, checkId = "nuclei.finding:x") => setup(profile, { ...over, job: { scan_id: "scan-1", retest_check_ids: [checkId] } });

  it("runs under a halt controller, so its tools can be stopped", async () => {
    let halt: unknown;
    m.recheck.mockImplementation(async () => {
      halt = currentHalt();
      return { ok: true, outcome: "fixed" };
    });
    const d = recheck("full");
    await work(d);
    expect(halt).toBeDefined();
    expect(job(d).status).toBe("completed");
  });

  it.each([
    ["the host is left out of an open engagement", { listed: { included: false } }],
    ["the engagement was stopped", { engagement: { state: "aborted" } }],
  ])("sends no test input when %s", async (_why, over) => {
    const d = recheck("full", over);
    await work(d);
    expect(m.recheck).not.toHaveBeenCalled();
    expect(job(d)).toMatchObject({ status: "failed", failure_code: "stopped", retry_count: 0 });
  });

  it("still runs one that only looks", async () => {
    const d = recheck("full", { engagement: { state: "aborted" } }, "nmap.open-port:22");
    await work(d);
    expect(m.recheck).toHaveBeenCalledTimes(1);
    expect(job(d).status).toBe("completed");
  });

  it("is recorded as stopped, and not tried again, when it is halted part-way", async () => {
    m.recheck.mockResolvedValue({ ok: false, error: "Testing was stopped part-way: the engagement for this target was stopped" });
    const d = recheck("full");
    await work(d);
    expect(job(d)).toMatchObject({ status: "failed", failure_code: "stopped", retry_count: 0 });
  });
});
