// S2: a scan that fails for a temporary reason is retried at most twice; a
// refusal, a stopped run and any offensive run never are; the owner gets one
// email when it finally fails. Runs the worker's own loop against an in-memory
// database and a fake clock.
import { beforeEach, describe, expect, it, vi } from "vitest";

const { executeScanMock, recheckMock, sendEmailMock, ssrfMock, verifiedMock, gateMock, offensiveMock } = vi.hoisted(() => ({
  executeScanMock: vi.fn(),
  recheckMock: vi.fn(),
  sendEmailMock: vi.fn(),
  ssrfMock: vi.fn(),
  verifiedMock: vi.fn(),
  gateMock: vi.fn(),
  offensiveMock: vi.fn(),
}));
vi.mock("../lib/scanExecution", () => ({ executeScan: executeScanMock }));
vi.mock("../lib/versionRecheck", () => ({ executeVersionRecheck: recheckMock }));
vi.mock("../lib/email", async (orig) => ({ ...(await orig<typeof import("../lib/email")>()), sendEmail: sendEmailMock }));
vi.mock("../lib/ownership", async (orig) => ({ ...(await orig<typeof import("../lib/ownership")>()), validateNoSsrf: ssrfMock, isDomainVerified: verifiedMock }));
vi.mock("../lib/offensiveGate", async (orig) => ({ ...(await orig<typeof import("../lib/offensiveGate")>()), evaluateOffensiveGate: gateMock, auditOffensiveGate: vi.fn(async () => {}) }));
vi.mock("../lib/offensiveWatchdog", () => ({ runOffensiveScan: offensiveMock }));

import { RETRY_DELAYS_MS } from "../lib/scanFailure";
import { memoryDb, type MemoryDb } from "../lib/threatWatch/testDb";
import { workQueue } from "./run-queued-scan-jobs";

const START = Date.parse("2026-12-23T03:00:00.000Z");
const HOST = "shop.test";

type Row = Record<string, unknown>;
let clock = START;
const runs: Array<{ at: number; profile: unknown; scanId: unknown }> = [];

function setup(job: Row = {}, extra: Record<string, Row[]> = {}): MemoryDb {
  const d = memoryDb({
    scan_jobs: [
      { id: "job-1", owner: "o1", target_url: `https://${HOST}/`, scan_id: null, scan_profile: null, status: "pending", attempts: 0, run_after: null, retry_count: 0, no_auto_retry: false, scan_created_by_worker: false, failure_code: null, failure_notified_at: null, ...job },
    ],
    scans: job.scan_id ? [{ id: job.scan_id, owner: "o1", target_url: `https://${HOST}/`, status: "queued" }] : [],
    subscriptions: [{ owner: "o1", plan: "tier_a", status: "active", notify_email: true }],
    users: [{ id: "o1", email: "owner@x.test", is_admin: false }],
    monitored_targets: [{ owner: "o1", target_url: `https://${HOST}/`, scan_profile: "full", scan_bundle_id: null }],
    ...extra,
  });
  d.functions.reset_stale_scan_jobs = () => 0;
  // Migration 108's claim: the oldest pending job whose time has come.
  d.functions.claim_scan_job = (args) => {
    const next = d.rows("scan_jobs").find((j) => j.status === "pending" && (!j.run_after || Date.parse(j.run_after as string) <= clock));
    if (!next) return [];
    Object.assign(next, { status: "running", claimed_by: args.worker_id, attempts: (next.attempts as number) + 1 });
    return [next];
  };
  return d;
}

const work = (d: MemoryDb) =>
  workQueue(d.client, "w1", {
    now: () => clock,
    sleep: async (ms) => {
      clock += ms;
    },
  });
const job = (d: MemoryDb) => d.rows("scan_jobs")[0];

beforeEach(() => {
  clock = START;
  runs.length = 0;
  for (const m of [executeScanMock, recheckMock, sendEmailMock, ssrfMock, verifiedMock, gateMock, offensiveMock]) m.mockReset();
  executeScanMock.mockImplementation(async (_c, scanId, _o, _t, options) => {
    runs.push({ at: clock, profile: options.profile, scanId });
    return { ok: false, error: "fetch failed" };
  });
  sendEmailMock.mockResolvedValue({ ok: true });
  ssrfMock.mockResolvedValue("ok");
  verifiedMock.mockResolvedValue(true);
  gateMock.mockResolvedValue({ allowed: true, engagementId: null });
  offensiveMock.mockImplementation(async (_a, _j, _s, _e, run) => run());
  for (const m of ["log", "warn", "error"] as const) vi.spyOn(console, m).mockImplementation(() => {});
});

describe("a site put off limits after its scan was queued", () => {
  it.each(["excluded", "third_party"])("is never scanned, and says why: %s", async (ownership_mark) => {
    verifiedMock.mockResolvedValue(false);
    const d = setup({}, { verifications: [], assets: [{ id: "a1", owner: "o1", kind: "web_host", asset_key: HOST, ownership_mark }] });
    await work(d);
    expect(runs).toEqual([]);
    expect(job(d)).toMatchObject({ status: "failed", attempts: 1, retry_count: 0, failure_code: "off_limits" });
    // Their own decision, so no email saying the scan failed.
    expect(sendEmailMock).not.toHaveBeenCalled();
  });
});

describe("temporary failures", () => {
  it("retries twice with an increasing delay, then fails for good with one email", async () => {
    const d = setup();
    await work(d);

    expect(runs).toHaveLength(3);
    expect(runs[1].at - runs[0].at).toBeGreaterThanOrEqual(RETRY_DELAYS_MS[0]);
    expect(runs[2].at - runs[1].at).toBeGreaterThanOrEqual(RETRY_DELAYS_MS[1]);
    expect(job(d)).toMatchObject({ status: "failed", retry_count: 2, failure_code: "temporary", last_error: "fetch failed" });
    expect(sendEmailMock).toHaveBeenCalledTimes(1);

    await work(d);
    expect(runs).toHaveLength(3);
    expect(sendEmailMock).toHaveBeenCalledTimes(1);
  });

  it("retries a scheduled scan with its own profile and the same scan, not as an on-demand scan", async () => {
    const d = setup();
    await work(d);
    expect(runs.map((r) => r.profile)).toEqual(["full", "full", "full"]);
    expect(new Set(runs.map((r) => r.scanId)).size).toBe(1);
    expect(d.rows("scans")).toHaveLength(1);
    expect(d.rows("scans")[0]).toMatchObject({ status: "failed" });
  });

  it("makes no billed AI call again on a retry", async () => {
    await work(setup());
    expect(executeScanMock.mock.calls.map((c) => c[4].skipAi)).toEqual([false, true, true]);
  });

  it("sends nothing when a retry succeeds", async () => {
    executeScanMock.mockResolvedValueOnce({ ok: false, error: "read ECONNRESET" }).mockResolvedValueOnce({ ok: true, score: 90 });
    const d = setup({ scan_id: "scan-1" });
    await work(d);
    expect(job(d)).toMatchObject({ status: "completed", retry_count: 1 });
    expect(sendEmailMock).not.toHaveBeenCalled();
  });

  it("shows the scan as queued, not failed, while it waits", async () => {
    const d = setup({ scan_id: "scan-1" });
    const seen: unknown[] = [];
    await workQueue(d.client, "w1", {
      now: () => clock,
      sleep: async (ms) => {
        seen.push(d.rows("scans")[0].status);
        clock += ms;
      },
    });
    expect(new Set(seen)).toEqual(new Set(["queued"]));
    expect(executeScanMock.mock.calls[0][4]).toMatchObject({ leaveFailureToCaller: true });
  });

  it("retries when something throws rather than returning an error", async () => {
    executeScanMock.mockRejectedValueOnce(new Error("fetch failed")).mockResolvedValueOnce({ ok: true, score: 90 });
    const d = setup();
    await work(d);
    expect(job(d)).toMatchObject({ status: "completed", retry_count: 1 });
  });

  it("retries when ownership could not be read, rather than calling it unverified", async () => {
    verifiedMock.mockResolvedValueOnce(false).mockResolvedValue(true);
    executeScanMock.mockResolvedValue({ ok: true, score: 90 });
    const d = setup();
    d.fail({ table: "verifications", op: "select", message: "fetch failed", once: true });
    await work(d);
    expect(job(d)).toMatchObject({ status: "completed", retry_count: 1 });
  });
});

describe("a second job for a scan that already finished", () => {
  it.each(["completed", "rechecked"])("never runs it again when the scan's status can't be read at first (%s)", async (status) => {
    const d = setup({ scan_id: "scan-1" }, { scans: [{ id: "scan-1", owner: "o1", target_url: `https://${HOST}/`, status }] });
    d.fail({ table: "scans", op: "select", message: "canceling statement due to statement timeout", once: true });
    await work(d);
    expect(runs).toEqual([]);
    expect(d.rows("scans")[0].status).toBe(status);
    expect(job(d)).toMatchObject({ status: "completed", retry_count: 1 });
  });

  it("isn't marked failed when its status can never be read", async () => {
    const d = setup({ scan_id: "scan-1" }, { scans: [{ id: "scan-1", owner: "o1", target_url: `https://${HOST}/`, status: "completed" }] });
    d.fail({ table: "scans", op: "select", message: "fetch failed" });
    await work(d);
    expect(runs).toEqual([]);
    expect(d.rows("scans")[0].status).toBe("completed");
    expect(job(d)).toMatchObject({ status: "failed", failure_code: "temporary" });
  });
});

describe("a site's scan window", () => {
  const site = (start: string, end: string) => ({ monitored_targets: [{ owner: "o1", target_url: `https://${HOST}/`, scan_profile: "full", scan_bundle_id: null, scan_window_start: start, scan_window_end: end, scan_window_tz: "UTC" }] });

  it("doesn't start a scheduled scan that was still queued when the window shut, and tells nobody it failed", async () => {
    const d = setup({}, site("20:00:00", "02:00:00"));
    await work(d);
    expect(executeScanMock).not.toHaveBeenCalled();
    expect(job(d)).toMatchObject({ status: "completed", scan_id: null });
    expect(sendEmailMock).not.toHaveBeenCalled();
  });

  it("doesn't retry once the window has shut", async () => {
    const d = setup({}, site("20:00:00", "03:01:00"));
    await work(d);
    expect(executeScanMock).toHaveBeenCalledTimes(1);
    expect(job(d)).toMatchObject({ status: "failed" });
  });

  it("doesn't hold back a scan somebody asked for", async () => {
    await work(setup({ scan_id: "s-now" }, site("20:00:00", "02:00:00")));
    expect(executeScanMock).toHaveBeenCalled();
  });
});

describe("failures that are never retried", () => {
  it.each([
    ["ownership not verified", () => verifiedMock.mockResolvedValue(false), "ownership"],
    ["a blocked address", () => ssrfMock.mockRejectedValue(new Error(`${HOST} resolves to restricted IP address 10.0.0.1`)), "blocked_address"],
    ["a plan refusal", () => executeScanMock.mockResolvedValue({ ok: false, error: "This plan does not include that scan" }), "not_allowed"],
    ["an authorisation refusal", () => executeScanMock.mockResolvedValue({ ok: false, error: "not authorised for this target" }), "not_allowed"],
    ["a target out of scope", () => executeScanMock.mockResolvedValue({ ok: false, error: "target is out of scope" }), "not_allowed"],
    ["an unknown error", () => executeScanMock.mockResolvedValue({ ok: false, error: "x is not a function" }), "internal"],
  ])("%s", async (_name, arrange, code) => {
    arrange();
    const d = setup();
    await work(d);
    expect(job(d)).toMatchObject({ status: "failed", attempts: 1, retry_count: 0, failure_code: code });
    expect(sendEmailMock).toHaveBeenCalledTimes(1);
    // A scheduled scan refused before it started still shows in the dashboard.
    expect(d.rows("scans")).toHaveLength(1);
    expect(d.rows("scans")[0]).toMatchObject({ status: "failed", owner: "o1" });
    expect(job(d).scan_id).toBe(d.rows("scans")[0].id);
  });

  it("a run whose tools were halted stays stopped", async () => {
    offensiveMock.mockResolvedValue({ ok: false, error: "Testing was stopped part-way: the connection timed out" });
    const d = setup({ scan_profile: "offensive" });
    await work(d);
    expect(offensiveMock).toHaveBeenCalledTimes(1);
    expect(job(d)).toMatchObject({ status: "failed", attempts: 1, retry_count: 0, failure_code: "stopped" });
    expect(sendEmailMock).toHaveBeenCalledTimes(1);
  });

  it.each([
    ["the offensive profile", { scan_profile: "offensive" }, {}],
    ["ai-pentest", { scan_profile: "ai-pentest" }, {}],
    [
      "a bundle that switches one offensive tool on",
      {},
      {
        monitored_targets: [{ owner: "o1", target_url: `https://${HOST}/`, scan_profile: "full", scan_bundle_id: "b1" }],
        scan_bundles: [{ id: "b1", base_profile: "full", tool_overrides: { contentDiscovery: true } }],
      },
    ],
  ])("a run using offensive-only tools through %s, even for a network fault", async (_name, jobRow, extra) => {
    const d = setup(jobRow as Row, extra as unknown as Record<string, Row[]>);
    await work(d);
    expect(runs).toHaveLength(1);
    expect(job(d)).toMatchObject({ status: "failed", retry_count: 0, no_auto_retry: true, failure_code: "test_not_repeated" });
    expect(sendEmailMock).toHaveBeenCalledTimes(1);
  });

  it("marks the job never-retry before any offensive tool starts", async () => {
    const d = setup({ scan_profile: "offensive" });
    let flag: unknown;
    offensiveMock.mockImplementation(async () => {
      flag = job(d).no_auto_retry;
      return { ok: true, score: 50 };
    });
    await work(d);
    expect(flag).toBe(true);
  });

  it("starts no offensive tool when that mark can't be saved", async () => {
    const d = setup({ scan_profile: "offensive" });
    d.fail({ table: "scan_jobs", op: "update", message: "fetch failed", once: true });
    await work(d);
    expect(offensiveMock).not.toHaveBeenCalled();
    expect(executeScanMock).not.toHaveBeenCalled();
    expect(job(d)).toMatchObject({ status: "failed", retry_count: 0 });
  });

  it("an offensive job that throws, or fails before its tools start", async () => {
    offensiveMock.mockRejectedValue(new Error("fetch failed"));
    const thrown = setup({ scan_profile: "offensive" });
    await work(thrown);
    expect(job(thrown)).toMatchObject({ status: "failed", attempts: 1 });

    ssrfMock.mockRejectedValue(new Error(`Could not resolve hostname: ${HOST}`));
    const early = setup({ scan_profile: "offensive" });
    await work(early);
    expect(job(early)).toMatchObject({ status: "failed", attempts: 1 });
  });

  it("a scan an admin cancelled while it ran, and nobody is emailed", async () => {
    const d = setup({ scan_id: "scan-1" });
    executeScanMock.mockImplementation(async () => {
      Object.assign(job(d), { status: "failed", last_error: "Cancelled by admin" });
      d.rows("scans")[0].status = "failed";
      return { ok: false, error: "fetch failed" };
    });
    await work(d);
    expect(executeScanMock).toHaveBeenCalledTimes(1);
    expect(job(d)).toMatchObject({ status: "failed", last_error: "Cancelled by admin", retry_count: 0 });
    expect(d.rows("scans")[0].status).toBe("failed");
    expect(sendEmailMock).not.toHaveBeenCalled();
  });
});

describe("before migration 108", () => {
  it("still ends the job and its own scan, with no retry and no second scan", async () => {
    const d = setup({ scan_id: "scan-1" });
    const real = d.client.from.bind(d.client);
    const missing = { data: null, error: { message: "column does not exist", code: "42703" } };
    const chain: Record<string, unknown> = {};
    for (const m of ["eq", "is", "not", "select", "limit"]) chain[m] = () => chain;
    chain.maybeSingle = async () => missing;
    chain.then = (resolve: (v: unknown) => unknown) => Promise.resolve(missing).then(resolve);
    const NEW = /run_after|retry_count|no_auto_retry|scan_created_by_worker|failure_code|failure_notified_at/;
    (d.client as unknown as { from: (t: string) => unknown }).from = (t) => {
      const b = real(t) as unknown as { select: (c?: string) => unknown; update: (v: object) => unknown };
      if (t !== "scan_jobs") return b;
      const { select, update } = b;
      b.select = (c) => (NEW.test(c ?? "") ? chain : select(c));
      b.update = (v) => (NEW.test(JSON.stringify(v)) ? chain : update(v));
      return b;
    };
    await work(d);
    expect(job(d)).toMatchObject({ status: "failed", last_error: "fetch failed" });
    expect(d.rows("scans")).toHaveLength(1);
    expect(d.rows("scans")[0].status).toBe("failed");
    expect(executeScanMock).toHaveBeenCalledTimes(1);
  });
});

describe("the final-failure email", () => {
  it("is plain, escaped and free of the raw error", async () => {
    executeScanMock.mockResolvedValue({ ok: false, error: 'relation "secret_table" <script>' });
    const d = setup({ target_url: "https://shop.test/?q=<b>" });
    await work(d);
    const mail = sendEmailMock.mock.calls[0][0];
    expect(mail.to).toBe("owner@x.test");
    expect(mail.subject).toContain(HOST);
    expect(mail.html).toContain(HOST);
    expect(mail.html).not.toMatch(/secret_table|<script|<b>/);
  });

  it("respects an owner who switched scan emails off", async () => {
    const d = setup({}, { subscriptions: [{ owner: "o1", plan: "pro", status: "active", notify_email: false }] });
    await work(d);
    expect(job(d).status).toBe("failed");
    expect(sendEmailMock).not.toHaveBeenCalled();
  });

  it("goes out once for a job the stale-job recovery failed, and never for old failures", async () => {
    const d = setup({ status: "failed", failure_code: "test_not_repeated", scan_id: "scan-1" });
    d.rows("scan_jobs").push({ ...job(d), id: "old", failure_code: null });
    await work(d);
    await work(d);
    expect(sendEmailMock).toHaveBeenCalledTimes(1);
  });

  it("is not sent for a recheck, which reports its own outcome", async () => {
    recheckMock.mockResolvedValue({ ok: false, error: "x is not a function" });
    const d = setup({ scan_profile: "exposure" }, { exposure_rechecks: [{ id: "rc-1", owner: "o1", reason: "manual", scan_job_id: "job-1", scan_id: null, status: "queued" }], emerging_threat_alerts: [] });
    await work(d);
    expect(job(d)).toMatchObject({ status: "failed" });
    expect(sendEmailMock).not.toHaveBeenCalled();
  });

  it("puts no address, site or error text in the public log", async () => {
    const lines: string[] = [];
    vi.mocked(console.warn).mockImplementation((...a) => void lines.push(a.join(" ")));
    vi.mocked(console.error).mockImplementation((...a) => void lines.push(a.join(" ")));
    executeScanMock.mockResolvedValue({ ok: false, error: `fetch failed for ${HOST}` });
    sendEmailMock.mockResolvedValue({ ok: false, error: "owner@x.test bounced" });
    await work(setup());
    expect(lines.length).toBeGreaterThan(0);
    expect(lines.join("\n")).not.toMatch(/shop\.test|owner@x\.test/);
  });
});

describe("one failure email per site until a scan of it finishes", () => {
  const EMAILED = "2026-12-22T03:20:00.000Z";
  const past = (over: Row): Row => ({ owner: "o1", target_url: `https://${HOST}/`, status: "failed", created_at: "2026-12-22T03:00:00.000Z", retry_count: 2, failure_code: "temporary", failure_notified_at: EMAILED, failure_emailed_at: EMAILED, ...over });
  /** A scan failing today, after these earlier jobs. */
  const failsAfter = async (...earlier: Row[]) => {
    const d = setup({ created_at: "2026-12-23T03:00:00.000Z" });
    d.rows("scan_jobs").push(...earlier.map((e, i) => past({ id: `old-${i}`, ...e })));
    await work(d);
    expect(job(d)).toMatchObject({ status: "failed" });
    return d;
  };

  it("says nothing more about a site it has already emailed about", async () => {
    const d = await failsAfter({});
    expect(sendEmailMock).not.toHaveBeenCalled();
    // Settled, so the sweep doesn't pick it up again.
    expect(job(d).failure_notified_at).toBeTruthy();
    expect(job(d).failure_emailed_at ?? null).toBeNull();
  });

  it("stays quiet through a run of failures, not just the second", async () => {
    await failsAfter({}, { created_at: "2026-12-22T15:00:00.000Z", failure_emailed_at: null });
    expect(sendEmailMock).not.toHaveBeenCalled();
  });

  it("emails again once a scan of the site has finished in between", async () => {
    const d = await failsAfter({}, { status: "completed", created_at: "2026-12-22T15:00:00.000Z", failure_code: null, failure_notified_at: null, failure_emailed_at: null });
    expect(sendEmailMock).toHaveBeenCalledTimes(1);
    expect(job(d).failure_emailed_at).toBeTruthy();
  });

  it("counts the emailed job itself finishing, after an admin ran it again", async () => {
    await failsAfter({ status: "completed" });
    expect(sendEmailMock).toHaveBeenCalledTimes(1);
  });

  it("isn't silenced by another site, another owner, or an email that never went out", async () => {
    await failsAfter({ target_url: "https://other.test/" }, { owner: "o2" }, { failure_emailed_at: null });
    expect(sendEmailMock).toHaveBeenCalledTimes(1);
  });

  it("doesn't count an email the provider refused", async () => {
    sendEmailMock.mockResolvedValue({ ok: false });
    const d = setup();
    await work(d);
    expect(job(d).failure_emailed_at ?? null).toBeNull();
  });

  it("tells the owner that it won't email about the site again until then", async () => {
    await work(setup());
    expect(sendEmailMock.mock.calls[0][0].html).toContain("We won't email you about this site again until a scan of it finishes.");
  });
});
