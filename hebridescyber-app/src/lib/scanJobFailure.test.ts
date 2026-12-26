import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { settleFailedJob } from "./scanJobFailure";
import { memoryDb } from "./threatWatch/testDb";

vi.mock("./email", async (original) => ({ ...(await original<typeof import("./email")>()), sendEmail: vi.fn(async () => ({ ok: true })) }));

const JOB = { id: "j", owner: "o", target_url: "https://site.example" };
const world = (job: Record<string, unknown> = {}) =>
  memoryDb({
    scan_jobs: [{ ...JOB, scan_id: "s", status: "running", retry_count: 0, no_auto_retry: false, failure_code: null, failure_notified_at: null, failure_emailed_at: null, retest_check_ids: null, ...job }],
    scans: [{ id: "s", owner: "o", status: "running" }],
    exposure_rechecks: [],
    threat_rechecks: [],
    subscriptions: [],
    users: [{ id: "o", email: "o@example.com" }],
  });
const settle = (d: ReturnType<typeof world>, offensive: () => Promise<boolean> = async () => false) =>
  settleFailedJob(d.client, JOB, "it broke", { failure: { code: "temporary", temporary: true }, offensive, siteUrl: "https://www.example.com", now: () => Date.parse("2026-12-26T10:00:00Z") });

beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => {
  vi.restoreAllMocks();
});

describe("settleFailedJob", () => {
  it("puts a temporary failure back in the queue, with its scan", async () => {
    const d = world();
    expect((await settle(d)).retryAt).not.toBeNull();
    expect(d.rows("scan_jobs")[0]).toMatchObject({ status: "pending", retry_count: 1 });
    expect(d.rows("scans")[0].status).toBe("queued");
  });

  it("never repeats a run marked not to be, and says that is why", async () => {
    const d = world({ no_auto_retry: true });
    expect(await settle(d)).toEqual({ retryAt: null, code: "test_not_repeated" });
    expect(d.rows("scan_jobs")[0]).toMatchObject({ status: "failed", failure_code: "test_not_repeated", retry_count: 0 });
  });

  it("doesn't repeat a run when it can't tell whether that would be attack traffic", async () => {
    const d = world();
    expect(await settle(d, async () => Promise.reject(new Error("down")))).toEqual({ retryAt: null, code: "test_not_repeated" });
    expect(d.rows("scan_jobs")[0].status).toBe("failed");
  });

  // The offensive() call sits between reading the job and requeueing it, so it stands in for another process.
  it.each([
    ["the ban on repeating it was set", { no_auto_retry: true }],
    ["another try was counted", { retry_count: 1 }],
    ["it was cancelled", { status: "failed", failure_code: "cancelled" }],
  ])("isn't requeued if %s in the meantime", async (_name, change) => {
    const d = world();
    const result = await settle(d, async () => {
      Object.assign(d.rows("scan_jobs")[0], change);
      return false;
    });
    expect(result.retryAt).toBeNull();
    expect(d.rows("scan_jobs")[0]).toMatchObject({ retry_count: 0, ...change, status: "failed" });
  });

  it("leaves the scan alone when somebody else settled the job first", async () => {
    const d = world({ status: "failed", failure_code: "cancelled" });
    await settle(d);
    expect(d.rows("scans")[0].status).toBe("running");
    expect(d.rows("scan_jobs")[0].failure_code).toBe("cancelled");
  });

  it("ends the scan again if a cancel lands between queueing the job and queueing the scan", async () => {
    const d = world();
    const from = d.client.from.bind(d.client);
    vi.spyOn(d.client, "from").mockImplementation(((table: string) => {
      if (table === "scans") Object.assign(d.rows("scan_jobs")[0], { status: "failed", failure_code: "cancelled" });
      return from(table);
    }) as never);
    await settle(d);
    expect(d.rows("scans")[0].status).toBe("failed");
  });

  it("adds a failed scan for a scheduled job that never made one, but not when it couldn't look", async () => {
    const d = world({ scan_id: null, retry_count: 2 });
    d.rows("scans").length = 0;
    await settle(d);
    expect(d.rows("scans")).toHaveLength(1);

    const unread = world({ scan_id: null, retry_count: 2 });
    unread.rows("scans").length = 0;
    unread.fail({ table: "scan_jobs", op: "select", message: "down", after: 1, once: true });
    await settle(unread);
    expect(unread.rows("scan_jobs")[0].status).toBe("failed");
    expect(unread.rows("scans")).toHaveLength(0);
  });
});
