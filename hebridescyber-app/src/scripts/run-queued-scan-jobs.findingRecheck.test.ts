// "Check it's fixed" on a deep check's finding (docs/API.md): the worker repeats
// every check the route made, then runs that finding's tools and not the site's scan.
import { beforeEach, describe, expect, it, vi } from "vitest";

const m = vi.hoisted(() => ({ scan: vi.fn(), recheck: vi.fn(), verified: vi.fn() }));
vi.mock("../lib/scanExecution", () => ({ executeScan: m.scan }));
vi.mock("../lib/findingRecheck", () => ({ executeFindingRecheck: m.recheck }));
vi.mock("../lib/ownership", async (orig) => ({ ...(await orig<typeof import("../lib/ownership")>()), validateNoSsrf: vi.fn(async () => {}), isDomainVerified: m.verified }));

import { memoryDb } from "../lib/threatWatch/testDb";
import { isRecheck } from "../lib/scanFailureEmail";
import { runOne } from "./run-queued-scan-jobs";

const JOB = { id: "j1", owner: "o1", target_url: "https://shop.test/", scan_id: "s1", scan_profile: null };
const SITE = { id: "t1", owner: "o1", target_url: JOB.target_url, scan_profile: "full", scan_bundle_id: null, scan_window_start: null, scan_window_end: null, scan_window_tz: null };
const db = (over: Record<string, Record<string, unknown>[]> = {}) =>
  memoryDb({
    scans: [{ id: "s1", owner: "o1", status: "running" }],
    scan_jobs: [{ ...JOB, status: "running", retry_count: 0, no_auto_retry: false, retest_check_ids: ["nuclei.finding:x"] }],
    subscriptions: [{ owner: "o1", plan: "pro", status: "active" }],
    users: [{ id: "o1", is_admin: false }],
    monitored_targets: [SITE],
    verifications: [],
    ...over,
  });

beforeEach(() => {
  m.scan.mockReset().mockResolvedValue({ ok: true, score: 80 });
  m.recheck.mockReset().mockResolvedValue({ ok: true, outcome: "fixed" });
  m.verified.mockReset().mockResolvedValue(true);
  for (const k of ["log", "warn", "error"] as const) vi.spyOn(console, k).mockImplementation(() => {});
});

describe("runOne with one finding to recheck", () => {
  it("runs that finding's tools at the site's own profile, and never the site's scan", async () => {
    const d = db();
    expect(await runOne(d.client, JOB)).toBe(true);
    expect(m.scan).not.toHaveBeenCalled();
    expect(m.recheck.mock.calls[0].slice(2)).toEqual(["s1", { checkIds: ["nuclei.finding:x"], tools: ["nuclei"], profile: "full" }]);
    expect(d.rows("scan_jobs")[0].status).toBe("completed");
  });

  it.each([
    ["ownership has lapsed", {}, false],
    ["the plan has lapsed", { subscriptions: [{ owner: "o1", plan: "pro", status: "cancelled" }] }, true],
    ["the site is no longer monitored", { monitored_targets: [] }, true],
    ["the profile no longer runs the tool", { monitored_targets: [{ ...SITE, scan_profile: "safe" }] }, true],
    ["the site is set to authorised testing", { monitored_targets: [{ ...SITE, scan_profile: "offensive" }] }, true],
    ["the site's scan window is shut", { monitored_targets: [{ ...SITE, scan_window_start: "01:00:00", scan_window_end: "05:00:00", scan_window_tz: "UTC" }] }, true],
  ])("runs nothing when %s", async (_why, over, verified) => {
    m.verified.mockResolvedValue(verified);
    const d = db(over);
    expect(await runOne(d.client, JOB, "w", { now: () => Date.parse("2026-12-24T12:00:00Z") })).toBe(false);
    expect(m.recheck).not.toHaveBeenCalled();
    expect(m.scan).not.toHaveBeenCalled();
    expect(d.rows("scan_jobs")[0].status).toBe("failed");
  });

  it("keeps a Lookout plan to checks that send no test payloads", async () => {
    const lookout = { subscriptions: [{ owner: "o1", plan: "lookout_essentials", status: "active" }] };
    await runOne(db(lookout).client, JOB);
    expect(m.recheck.mock.calls[0][3]).toMatchObject({ profile: "exposure", tools: ["nuclei"] });
    const d = db({ ...lookout, scan_jobs: [{ ...JOB, status: "running", retry_count: 0, no_auto_retry: false, retest_check_ids: ["arjun.hidden-parameter:u"] }] });
    expect(await runOne(d.client, JOB)).toBe(false);
    expect(m.recheck).toHaveBeenCalledTimes(1);
  });

  it("goes back in the queue when this worker doesn't have the tool", async () => {
    m.recheck.mockResolvedValue({ ok: false, error: "not on this worker", temporary: true });
    const d = db();
    expect(await runOne(d.client, JOB)).toBe(false);
    expect(d.rows("scan_jobs")[0]).toMatchObject({ status: "pending", retry_count: 1 });
  });

  it("runs nothing when it can't tell whether this is a recheck", async () => {
    const d = db();
    d.fail({ table: "scan_jobs", op: "select", message: "timeout", once: true });
    expect(await runOne(d.client, JOB)).toBe(false);
    expect(m.scan).not.toHaveBeenCalled();
    expect(m.recheck).not.toHaveBeenCalled();
  });

  it("isn't reported to the owner as a failed scan", async () => {
    expect(await isRecheck(db().client, "j1")).toBe(true);
    expect(await isRecheck(db({ scan_jobs: [{ ...JOB, status: "failed" }] }).client, "j1")).toBe(false);
  });

  it("leaves an ordinary on-demand scan alone", async () => {
    await runOne(db({ scan_jobs: [{ ...JOB, status: "running" }] }).client, JOB);
    expect(m.scan).toHaveBeenCalledTimes(1);
    expect(m.recheck).not.toHaveBeenCalled();
  });
});
