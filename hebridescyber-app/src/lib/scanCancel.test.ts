import { afterEach, describe, expect, it, vi } from "vitest";
import { requestCancel, watchForCancel } from "./scanCancel";
import { HaltController, runWithHalt } from "./toolHalt";
import { memoryDb } from "./threatWatch/testDb";
import { runOffensiveScan } from "./offensiveWatchdog";
import { settleFailedJob } from "./scanJobFailure";
import { customerFailureText } from "./scanFailure";

const NOW = new Date("2026-12-25T10:00:00Z");
const db = (job: Record<string, unknown> | null, more: Record<string, Record<string, unknown>[]> = {}) =>
  memoryDb({
    scan_jobs: job ? [{ id: "j", owner: "o", scan_id: "s", status: "pending", retest_check_ids: null, failure_notified_at: null, ...job }] : [],
    scans: [{ id: "s", owner: "o", status: "queued" }],
    exposure_rechecks: [],
    threat_rechecks: [],
    ...more,
  });

afterEach(() => vi.restoreAllMocks());

describe("requestCancel", () => {
  it("ends a scan that hasn't started, at once", async () => {
    const d = db({});
    expect(await requestCancel(d.client, "s", NOW)).toBe("cancelled");
    expect(d.rows("scan_jobs")[0]).toMatchObject({ status: "failed", failure_code: "cancelled", failure_notified_at: NOW.toISOString() });
    expect(d.rows("scans")[0]).toMatchObject({ status: "failed" });
  });

  it("asks a running scan to stop, and leaves its status to the worker", async () => {
    const d = db({ status: "running" });
    expect(await requestCancel(d.client, "s", NOW)).toBe("stopping");
    expect(d.rows("scan_jobs")[0]).toMatchObject({ status: "running", cancel_requested_at: NOW.toISOString() });
    expect(d.rows("scans")[0]).toMatchObject({ status: "queued" });
  });

  it("says when there is nothing left to cancel", async () => {
    expect(await requestCancel(db({ status: "completed" }).client, "s", NOW)).toBe("finished");
    expect(await requestCancel(db(null).client, "s", NOW)).toBe("unstarted");
  });

  it("finishes a cancel that failed half-way when asked again", async () => {
    const d = db({});
    d.fail({ table: "scans", op: "update", message: "down", once: true });
    await expect(requestCancel(d.client, "s", NOW)).rejects.toThrow(/down/);
    expect(d.rows("scans")[0].status).toBe("queued");
    expect(await requestCancel(d.client, "s", NOW)).toBe("cancelled");
    expect(d.rows("scans")[0].status).toBe("failed");
  });

  it("ends a scan left running after its job failed, which nothing else will", async () => {
    const d = db({ status: "failed", failure_code: "tool_error" }, { scans: [{ id: "s", owner: "o", status: "running" }] });
    expect(await requestCancel(d.client, "s", NOW)).toBe("cancelled");
    expect(d.rows("scans")[0].status).toBe("failed");
    // Already ended: nothing to do.
    expect(await requestCancel(d.client, "s", NOW)).toBe("finished");
  });

  it("is too late once the results are stored, though the worker is still tidying up", async () => {
    const d = db({ status: "running" }, { scans: [{ id: "s", owner: "o", status: "completed" }] });
    expect(await requestCancel(d.client, "s", NOW)).toBe("finished");
    expect(d.rows("scan_jobs")[0].cancel_requested_at ?? null).toBeNull();
  });

  it("cancels nothing when it can't tell whether this is a recheck", async () => {
    for (const table of ["threat_rechecks", "exposure_rechecks"]) {
      const d = db({});
      d.fail({ table, op: "*", message: "down" });
      await expect(requestCancel(d.client, "s", NOW), table).rejects.toThrow(/down/);
      expect(d.rows("scan_jobs")[0].status).toBe("pending");
    }
  });

  it("a retry being queued at the same moment doesn't bring the scan back", async () => {
    const d = db({ status: "running", retry_count: 0, no_auto_retry: false }, { users: [], notification_preferences: [] });
    let cancelled = false;
    const client = new Proxy(d.client, {
      get: (t, k) => k !== "from" ? Reflect.get(t, k) : (table: string) => {
        const job = d.rows("scan_jobs")[0];
        // The cancel lands whole between the job going back in the queue and the scan's own update.
        if (table === "scans" && job.status === "pending" && !cancelled) {
          cancelled = true;
          Object.assign(job, { status: "failed", failure_code: "cancelled" });
          Object.assign(d.rows("scans")[0], { status: "failed" });
        }
        return t.from(table);
      },
    });
    await settleFailedJob(client, { id: "j", owner: "o", target_url: "https://x.test" }, "network", { failure: { code: "worker_error", temporary: true } as never, offensive: async () => false, siteUrl: "https://x.test", now: () => NOW.getTime() });
    expect(cancelled).toBe(true);
    expect(d.rows("scans")[0].status).toBe("failed");
  });

  it("leaves a recheck alone: stopping one would lose an answer someone is waiting for", async () => {
    expect(await requestCancel(db({ retest_check_ids: ["tls.expired"] }).client, "s", NOW)).toBe("recheck");
    expect(await requestCancel(db({}, { threat_rechecks: [{ id: "r", scan_job_id: "j" }] }).client, "s", NOW)).toBe("recheck");
  });
});

describe("watchForCancel", () => {
  it("halts the run once the customer cancels, and stops looking", async () => {
    const d = db({ status: "running", cancel_requested_at: null });
    const controller = new HaltController();
    const watch = watchForCancel(d.client, "j", controller, 5);
    await new Promise((r) => setTimeout(r, 25));
    expect(controller.halted).toBe(false);
    d.rows("scan_jobs")[0].cancel_requested_at = NOW.toISOString();
    await vi.waitFor(() => expect(controller.halted).toBe(true));
    watch.stop();
  });

  it("carries on when the question can't be answered", async () => {
    const controller = new HaltController();
    const client = { from: () => { throw new Error("down"); } };
    const watch = watchForCancel(client as never, "j", controller, 5);
    await new Promise((r) => setTimeout(r, 25));
    expect(controller.halted).toBe(false);
    watch.stop();
  });
});

it("a cancelled penetration test stops its own tools too", async () => {
  const outer = new HaltController();
  const run = runWithHalt(outer, () =>
    runOffensiveScan(memoryDb({}).client, { id: "j", owner: "o", target_url: "https://x.test" }, "s", null, async () => {
      outer.halt("the scan was cancelled");
      const { assertNotHalted } = await import("./toolHalt");
      assertNotHalted();
      return "ran on";
    }, { check: async () => ({ allowed: true, engagementId: null }) as never }),
  );
  await expect(run).rejects.toThrow(/cancelled/);
});

it("tells the customer they cancelled it", () => {
  expect(customerFailureText("cancelled")).toMatch(/cancelled/i);
});
