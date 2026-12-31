// @vitest-environment node
// runOffensiveScan end to end with a real tool process: a stop part-way kills the
// tool, refuses the next one, fails the run before anything is "stored", and is
// audited. Real timers and real child processes, so the kill path is the real one.
import { describe, it, expect, vi, beforeEach } from "vitest";

const { audit, evaluate, facts } = vi.hoisted(() => ({ audit: vi.fn(), evaluate: vi.fn(), facts: { fromDatabase: false } }));
vi.mock("./audit", () => ({ logAuditEvent: audit }));
// One system in scope and nothing wrong, unless a test sets facts.fromDatabase.
vi.mock("./exploitability/load", async (original) => {
  const real = await original<typeof import("./exploitability/load")>();
  const fine = {
    lookupFailed: false,
    engagement: { id: "eng-1", owner: "owner-1", state: "in_window", windowStart: "2020-01-01T00:00:00Z", windowEnd: "2099-01-01T00:00:00Z", expiresAt: "2099-01-01T00:00:00Z", testingWindows: [], paused: false, scanProfile: "offensive" },
    scopeHosts: [{ host: "shop.example.com", included: true }],
    domainVerified: true,
    authorization: { revoked_at: null, expires_at: null, engagement_id: "eng-1" },
  };
  return { ...real, loadEngagementScopeFacts: async (...args: Parameters<typeof real.loadEngagementScopeFacts>) => (facts.fromDatabase ? real.loadEngagementScopeFacts(...args) : fine) };
});
vi.mock("./offensiveGate", async (original) => ({ ...(await original<typeof import("./offensiveGate")>()), evaluateOffensiveGate: evaluate }));

import { execTool } from "./execTool";
import type { OffensiveGateDecision } from "./offensiveGate";
import { runActiveScan, runOffensiveScan } from "./offensiveWatchdog";
import { memoryDb } from "./threatWatch/testDb";
import { ToolHaltedError, assertNotHalted, hostAllowedInRun } from "./toolHalt";

const admin = memoryDb({ assets: [] }).client;
const job = { id: "job-1", owner: "owner-1", target_url: "https://shop.example.com" };
const NODE = process.execPath;
const ALLOWED: OffensiveGateDecision = { allowed: true, engagementId: "eng-1" };
const STOPPED: OffensiveGateDecision = { allowed: false, reason: "out_of_engagement_scope", engagementId: "eng-1", scopeRefusal: "engagement_state_disallows" };

/** Stands in for executeScan: a long tool, then a second tool, then the store step guarded by assertNotHalted. */
async function fakeScan(stored: string[]) {
  await execTool(NODE, ["-e", "setTimeout(() => {}, 30000)"]).catch(() => undefined);
  await execTool(NODE, ["-e", "0"]).catch((err) => stored.push(err instanceof ToolHaltedError ? "second tool refused" : "second tool failed"));
  assertNotHalted();
  stored.push("results stored");
  return "done";
}

beforeEach(() => {
  audit.mockReset();
  evaluate.mockReset();
  facts.fromDatabase = false;
});

describe("runOffensiveScan", () => {
  it("stops a running tool when the gate starts refusing, and the run fails before storing anything", async () => {
    const stored: string[] = [];
    const check = vi.fn().mockResolvedValueOnce(ALLOWED).mockResolvedValue(STOPPED);
    const started = Date.now();
    await expect(runOffensiveScan(admin, job, "scan-1", "eng-1", () => fakeScan(stored), { intervalMs: 150, check })).rejects.toBeInstanceOf(ToolHaltedError);
    expect(Date.now() - started).toBeLessThan(10_000);
    expect(stored).toEqual(["second tool refused"]);
    expect(audit).toHaveBeenCalledTimes(1);
    expect(audit.mock.calls[0][1]).toMatchObject({
      action: "offensive_scan.halted",
      resourceType: "scan_job",
      resourceId: "job-1",
      metadata: { scan_id: "scan-1", engagement_id: "eng-1", reason: "out_of_engagement_scope", scope_refusal: "engagement_state_disallows", tools_running: 1 },
    });
  });

  it("leaves a run alone while the gate keeps passing, and stops checking afterwards", async () => {
    const check = vi.fn().mockResolvedValue(ALLOWED);
    const result = await runOffensiveScan(admin, job, "scan-1", "eng-1", async () => {
      await new Promise((r) => setTimeout(r, 400));
      await execTool(NODE, ["-e", "0"]);
      assertNotHalted();
      return "done";
    }, { intervalMs: 100, check });
    expect(result).toBe("done");
    const calls = check.mock.calls.length;
    expect(calls).toBeGreaterThan(0);
    await new Promise((r) => setTimeout(r, 300));
    expect(check.mock.calls.length).toBe(calls);
    expect(audit).not.toHaveBeenCalled();
  });
});

describe("the check at the start of a run", () => {
  it.each([
    ["the engagement has just been stopped", async () => STOPPED, "out_of_engagement_scope"],
    ["the check can't be made", async () => Promise.reject(new Error("down")), "check_failed"],
  ])("starts nothing when %s", async (_why, check, reason) => {
    const run = vi.fn(async () => "ran");
    await expect(runOffensiveScan(admin, job, "scan-1", "eng-1", run, { check })).rejects.toBeInstanceOf(ToolHaltedError);
    expect(run).not.toHaveBeenCalled();
    expect(audit.mock.calls.map((c) => c[1])).toEqual([expect.objectContaining({ action: "offensive_scan.halted", metadata: expect.objectContaining({ reason, engagement_id: "eng-1" }) })]);
  });
});

describe("a run under one engagement", () => {
  it.each([
    ["another engagement", { allowed: true, engagementId: "eng-2" }],
    ["no engagement", { allowed: true, engagementId: null }],
  ] as [string, OffensiveGateDecision][])("stops when the gate now passes under %s", async (_what, now) => {
    const stored: string[] = [];
    const check = vi.fn().mockResolvedValueOnce(ALLOWED).mockResolvedValue(now);
    await expect(runOffensiveScan(admin, job, "scan-1", "eng-1", () => fakeScan(stored), { intervalMs: 150, check })).rejects.toThrow(/different engagement/);
    expect(stored).toEqual(["second tool refused"]);
    expect(audit.mock.calls[0][1]).toMatchObject({ metadata: { engagement_id: "eng-1", reason: "engagement_changed" } });
  });

  it("stops one that began with no engagement when the site joins one", async () => {
    const run = vi.fn(async () => "ran");
    await expect(runOffensiveScan(admin, job, "scan-1", null, run, { check: async () => ALLOWED })).rejects.toThrow(/different engagement/);
    expect(run).not.toHaveBeenCalled();
  });
});

describe("runActiveScan: an ordinary scan with tools that send test input", () => {
  const site = (state: string, included = true) =>
    memoryDb({
      engagements: [{ id: "eng-1", owner: "owner-1", state, aborted_at: null, created_at: "2026-11-01T00:00:00Z" }],
      engagement_scope_hosts: [{ id: "s1", engagement_id: "eng-1", owner: "owner-1", host: "shop.example.com", included, removed_at: null }],
    });

  it("runs on a host no engagement holds back", async () => {
    expect(await runActiveScan(site("in_window").client, job, "scan-1", async () => "done", { intervalMs: 50 })).toBe("done");
    expect(audit).not.toHaveBeenCalled();
  });

  it("starts nothing when an engagement holds it back, or that can't be read", async () => {
    const unreadable = site("in_window");
    unreadable.fail({ table: "engagements", op: "select", message: "down" });
    for (const d of [site("aborted"), site("in_window", false), unreadable]) {
      const run = vi.fn(async () => "ran");
      await expect(runActiveScan(d.client, job, "scan-1", run)).rejects.toBeInstanceOf(ToolHaltedError);
      expect(run).not.toHaveBeenCalled();
    }
  });

  it("is stopped part-way when the customer stops the engagement", async () => {
    const d = site("in_window");
    const stored: string[] = [];
    const run = runActiveScan(d.client, job, "scan-1", () => {
      d.rows("engagements")[0].state = "aborted";
      return fakeScan(stored);
    }, { intervalMs: 100 });
    await expect(run).rejects.toThrow(/engagement for this target was stopped/);
    expect(stored).toEqual(["second tool refused"]);
    expect(audit.mock.calls[0][1]).toMatchObject({ action: "offensive_scan.halted", metadata: { engagement_id: "eng-1", reason: "engagement_stopped" } });
  });
});

describe("a host marked as not to be tested (UP-02)", () => {
  const asset = (asset_key: string, ownership_mark: string | null) => ({ id: `a-${asset_key}`, owner: "owner-1", kind: "web_host", asset_key, ownership_mark });
  const check = async () => ({ allowed: true as const, engagementId: null });

  it("is never contacted, in a run with no list of hosts too", async () => {
    const d = memoryDb({ assets: [asset("pay.shop.example.com", "third_party"), asset("api.shop.example.com", "ours")] });
    const seen = await runOffensiveScan(d.client, job, "scan-1", null, async () => ["pay.shop.example.com", "api.shop.example.com", "shop.example.com"].map(hostAllowedInRun), { check });
    expect(seen).toEqual([false, true, true]);
  });

  it("stops the run when it is marked part-way", async () => {
    const d = memoryDb({ assets: [asset("pay.shop.example.com", null)] });
    const stored: string[] = [];
    const run = runOffensiveScan(d.client, job, "scan-1", null, () => {
      d.rows("assets")[0].ownership_mark = "excluded";
      return fakeScan(stored);
    }, { intervalMs: 100, check });
    await expect(run).rejects.toThrow(/marked as not to be tested/);
    expect(stored).toEqual(["second tool refused"]);
    expect(audit.mock.calls[0][1]).toMatchObject({ action: "offensive_scan.halted", metadata: { reason: "host_off_limits" } });
  });

  it("carries on when the mark is on another site, or was there from the start", async () => {
    const d = memoryDb({ assets: [asset("pay.shop.example.com", "excluded"), asset("other.example.net", null)] });
    const run = runOffensiveScan(d.client, job, "scan-1", null, async () => {
      d.rows("assets")[1].ownership_mark = "excluded";
      await new Promise((r) => setTimeout(r, 300));
      assertNotHalted();
      return "done";
    }, { intervalMs: 50, check });
    expect(await run).toBe("done");
  });
});

describe("a system taken out of the test part-way (migration 174)", () => {
  const host = (name: string, more: object = {}) => ({ id: `h-${name}`, engagement_id: "eng-1", host: name, included: true, removed_at: null, ...more });
  const HOSTS = ["shop.example.com", "api.example.com"];
  const start = () => {
    facts.fromDatabase = true;
    return memoryDb({
      assets: [],
      engagements: [{ id: "eng-1", owner: "owner-1", state: "in_window", window_start: "2020-01-01T00:00:00Z", window_end: "2099-01-01T00:00:00Z", expires_at: "2099-01-01T00:00:00Z", scan_profile: "offensive" }],
      engagement_scope_hosts: [host("shop.example.com"), host("api.example.com"), host("old.example.com", { included: false })],
      engagement_testing_windows: [],
      offensive_scan_authorizations: HOSTS.map((h) => ({ id: `z-${h}`, owner: "owner-1", target_host: h, engagement_id: "eng-1", authorized_at: "2026-11-01T00:00:00Z", expires_at: null, revoked_at: null })),
      verifications: HOSTS.map((h) => ({ id: `v-${h}`, owner: "owner-1", domain: h, verified_at: "2026-12-01T00:00:00Z", expires_at: "2099-01-01T00:00:00Z" })),
      monitored_targets: [],
    });
  };
  const check = async () => ALLOWED;

  it("stops a run on another system that could still have reached it", async () => {
    const d = start();
    const stored: string[] = [];
    let before: boolean[] = [];
    const run = runOffensiveScan(d.client, job, "scan-1", "eng-1", () => {
      before = ["shop.example.com", "api.example.com", "old.example.com"].map(hostAllowedInRun);
      const rows = d.rows("engagement_scope_hosts");
      rows[1].removed_at = "2026-12-28T00:00:00Z";
      rows.push(host("api.example.com", { id: "h-out", included: false, taken_out_at: "2026-12-28T00:00:00Z" }));
      return fakeScan(stored);
    }, { intervalMs: 100, check });
    await expect(run).rejects.toThrow(/taken out of the test/);
    expect(before).toEqual([true, true, false]);
    expect(stored).toEqual(["second tool refused"]);
    expect(audit.mock.calls[0][1]).toMatchObject({ action: "offensive_scan.halted", metadata: { reason: "host_taken_out" } });
  });

  it("stops when another system stops being allowed for any other reason", async () => {
    const d = start();
    const run = runOffensiveScan(d.client, job, "scan-1", "eng-1", () => {
      d.rows("offensive_scan_authorizations")[1].revoked_at = "2026-12-28T00:00:00Z";
      return fakeScan([]);
    }, { intervalMs: 100, check });
    await expect(run).rejects.toThrow(/may no longer be tested/);
    expect(audit.mock.calls[0][1]).toMatchObject({ metadata: { reason: "host_left_scope", scope_refusal: "authorization_missing" } });
  });

  it("carries on while the scope is unchanged", async () => {
    const run = runOffensiveScan(start().client, job, "scan-1", "eng-1", async () => {
      await new Promise((r) => setTimeout(r, 300));
      assertNotHalted();
      return "done";
    }, { intervalMs: 50, check });
    expect(await run).toBe("done");
  });

  it("stops when the scope can't be read any more", async () => {
    const d = start();
    let broken = false;
    const client = new Proxy(d.client, { get: (t, p) => (p === "from" ? (table: string) => { if (broken && table === "engagement_scope_hosts") throw new Error("db down"); return t.from(table); } : Reflect.get(t, p)) });
    const run = runOffensiveScan(client, job, "scan-1", "eng-1", () => ((broken = true), fakeScan([])), { intervalMs: 100, check });
    await expect(run).rejects.toThrow(/could not be re-checked/);
  });
});

describe("runOffensiveScan default check", () => {
  it("asks the real gate for this job's owner and target when no check is given", async () => {
    evaluate.mockResolvedValue(ALLOWED);
    const result = await runOffensiveScan(admin, job, "scan-1", "eng-1", () => new Promise((r) => setTimeout(() => r("done"), 250)), { intervalMs: 50 });
    expect(result).toBe("done");
    expect(evaluate).toHaveBeenCalledWith(admin, "owner-1", "https://shop.example.com");
  });
});
