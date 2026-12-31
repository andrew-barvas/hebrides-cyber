import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { sweepScanFailures } from "./scanFailureEmail";
import { settleFailedJob } from "./scanJobFailure";
import { sendEmail } from "./email";
import { memoryDb } from "./threatWatch/testDb";

vi.mock("./email", async (original) => ({ ...(await original<typeof import("./email")>()), sendEmail: vi.fn(async () => ({ ok: true })) }));

const JOB = { id: "j", owner: "o", target_url: "https://site.example" };
const world = (job: Record<string, unknown> = {}) =>
  memoryDb({
    scan_jobs: [{ ...JOB, scan_id: "s", status: "running", retry_count: 0, no_auto_retry: false, failure_code: null, failure_notified_at: null, cancel_requested_at: null, failure_emailed_at: null, retest_check_ids: null, ...job }],
    scans: [{ id: "s", owner: "o", status: "running" }],
    exposure_rechecks: [],
    threat_rechecks: [],
    subscriptions: [],
    users: [{ id: "o", email: "o@example.com" }],
    webhooks: [{ id: "w", owner: "o", events: ["scan.failed"], disabled_at: null }],
    webhook_deliveries: [],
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

  it("tells a scan.failed webhook once, when it has given up, with emails switched off", async () => {
    const retried = world();
    await settle(retried);
    expect(retried.rows("webhook_deliveries")).toEqual([]);

    const d = world({ retry_count: 2 });
    d.rows("subscriptions").push({ id: "sub", owner: "o", notify_email: false });
    await settle(d);
    await sweepScanFailures(d.client, "https://www.example.com");
    expect(d.rows("webhook_deliveries")).toHaveLength(1);
    expect(d.rows("webhook_deliveries")[0]).toMatchObject({ event_type: "scan.failed", payload: { data: { scan_id: "s", target_url: JOB.target_url, reason: "temporary" } } });
  });

  it("sends no scan.failed for a scan its owner cancelled, a site they put off limits, or a recheck", async () => {
    const cancelled = world({ status: "failed", failure_code: "cancelled" });
    await sweepScanFailures(cancelled.client, "https://www.example.com");
    const marked = world({ status: "failed", failure_code: "off_limits" });
    await sweepScanFailures(marked.client, "https://www.example.com");
    const recheck = world({ retry_count: 2, retest_check_ids: ["headers.csp"] });
    await settle(recheck);
    // Asked to stop, but its worker died before it noticed.
    const stopping = world({ retry_count: 2, cancel_requested_at: "2026-12-26T09:00:00Z" });
    await settle(stopping);
    expect(marked.rows("scan_jobs")[0].failure_notified_at).toBeTruthy();
    expect([cancelled, marked, recheck, stopping].flatMap((d) => d.rows("webhook_deliveries"))).toEqual([]);
  });

  it("never says a finished scan failed, when only its job was left open", async () => {
    const d = world({ status: "failed", failure_code: "test_not_repeated" });
    d.rows("scans")[0].status = "completed";
    expect(await sweepScanFailures(d.client, "https://www.example.com")).toBe(0);
    expect(d.rows("webhook_deliveries")).toEqual([]);
    expect(d.rows("scan_jobs")[0].failure_notified_at).not.toBeNull(); // settled: the sweep doesn't ask again
  });

  it("waits for the next sweep when it can't tell what kind of scan it was", async () => {
    const d = world({ status: "failed", failure_code: "temporary" });
    d.fail({ table: "threat_rechecks", op: "select", message: "down", once: true });
    await sweepScanFailures(d.client, "https://www.example.com");
    expect(d.rows("webhook_deliveries")).toEqual([]);
    expect(d.rows("scan_jobs")[0].failure_notified_at).toBeNull();
    await sweepScanFailures(d.client, "https://www.example.com");
    expect(d.rows("webhook_deliveries")).toHaveLength(1);
  });

  it.each(["users", "subscriptions"])("isn't marked as told when %s can't be read, so the next sweep emails them", async (table) => {
    vi.mocked(sendEmail).mockClear();
    const d = world({ status: "failed", failure_code: "temporary" });
    d.fail({ table, op: "select", message: "down", once: true });
    expect(await sweepScanFailures(d.client, "https://www.example.com")).toBe(0);
    expect(d.rows("scan_jobs")[0].failure_notified_at).toBeNull();
    expect(await sweepScanFailures(d.client, "https://www.example.com")).toBe(1);
    expect(sendEmail).toHaveBeenCalledTimes(1);
    expect(d.rows("webhook_deliveries")).toHaveLength(1);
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
