// @vitest-environment node
// runOffensiveScan end to end with a real tool process: a stop part-way kills the
// tool, refuses the next one, fails the run before anything is "stored", and is
// audited. Real timers and real child processes, so the kill path is the real one.
import { describe, it, expect, vi, beforeEach } from "vitest";

const { audit, evaluate } = vi.hoisted(() => ({ audit: vi.fn(), evaluate: vi.fn() }));
vi.mock("./audit", () => ({ logAuditEvent: audit }));
vi.mock("./offensiveGate", async (original) => ({ ...(await original<typeof import("./offensiveGate")>()), evaluateOffensiveGate: evaluate }));

import { execTool } from "./execTool";
import type { OffensiveGateDecision } from "./offensiveGate";
import { runOffensiveScan } from "./offensiveWatchdog";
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
    const result = await runOffensiveScan(admin, job, "scan-1", null, async () => {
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
  const start = () =>
    memoryDb({
      assets: [],
      engagements: [{ id: "eng-1", owner: "owner-1", state: "in_window", window_start: null, window_end: null, expires_at: null, scan_profile: "offensive" }],
      engagement_scope_hosts: [host("shop.example.com"), host("api.example.com"), host("old.example.com", { included: false })],
      engagement_testing_windows: [],
      offensive_scan_authorizations: [],
      domain_verifications: [],
      monitored_targets: [],
    });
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
