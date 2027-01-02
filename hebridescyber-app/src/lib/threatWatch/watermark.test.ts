import { describe, expect, it, vi } from "vitest";
import { memoryDb } from "./testDb";
import { catchUpSince, customerCheckRun, readCustomerCheckRun, fullSweepDue, hoursSince, kevLookbackDays, MAX_KEV_LOOKBACK_DAYS, readRun, recordRun, RUN_JOBS, staleness, succeededRecently } from "./watermark";

const NOW = new Date("2026-12-14T12:00:00.000Z");
const ago = (hours: number) => new Date(NOW.getTime() - hours * 3_600_000).toISOString();

describe("kevLookbackDays", () => {
  it("is 3 days by default and after a recent success", () => {
    expect(kevLookbackDays(null, NOW)).toBe(3);
    expect(kevLookbackDays("garbage", NOW)).toBe(3);
    expect(kevLookbackDays(ago(6), NOW)).toBe(3);
  });

  it("grows to cover a run that was skipped: now − last success + 6 hours", () => {
    expect(kevLookbackDays(ago(4 * 24), NOW)).toBe(5); // 4 days + 6 h → 5 whole days
    expect(kevLookbackDays(ago(3 * 24 - 6), NOW)).toBe(3);
    expect(kevLookbackDays(ago(3 * 24 - 5), NOW)).toBe(4);
  });

  it("is capped", () => {
    expect(kevLookbackDays(ago(365 * 24), NOW)).toBe(MAX_KEV_LOOKBACK_DAYS);
  });
});

describe("catchUpSince", () => {
  it("starts an hour before the last success, or 7 days back on the first run", () => {
    expect(catchUpSince(ago(6), NOW)).toBe(ago(7));
    expect(catchUpSince(null, NOW)).toBe(ago(7 * 24));
    expect(catchUpSince("nope", NOW)).toBe(ago(7 * 24));
  });
});

describe("timing helpers", () => {
  it("hoursSince", () => {
    expect(hoursSince(ago(2.5), NOW)).toBeCloseTo(2.5);
    expect(hoursSince(null, NOW)).toBeNull();
    expect(hoursSince("x", NOW)).toBeNull();
  });

  it("succeededRecently is within the last 2 hours, and never for a future time", () => {
    expect(succeededRecently(ago(1), NOW)).toBe(true);
    expect(succeededRecently(ago(2), NOW)).toBe(false);
    expect(succeededRecently(ago(-1), NOW)).toBe(false);
    expect(succeededRecently(null, NOW)).toBe(false);
  });

  it("fullSweepDue every 24 hours", () => {
    expect(fullSweepDue(null, NOW)).toBe(true);
    expect(fullSweepDue(ago(23), NOW)).toBe(false);
    expect(fullSweepDue(ago(24), NOW)).toBe(true);
  });

  it("tells a customer when the check last finished, whether it's late and whether the last attempt failed, never the error itself", () => {
    const row = (last_success_at: string | null, last_error: string | null = null) => ({ job: "engine", last_success_at, last_started_at: null, last_error });
    expect(customerCheckRun(null, NOW)).toEqual({ lastFinishedAt: null, late: true, failed: false });
    expect(customerCheckRun(row(ago(11)), NOW)).toEqual({ lastFinishedAt: ago(11), late: false, failed: false });
    expect(customerCheckRun(row(ago(12), "owner-1: relation x broke"), NOW)).toEqual({ lastFinishedAt: ago(12), late: true, failed: true });
  });

  it("a run record that can't be read is unknown, not late", async () => {
    const broken = { from: () => ({ select: () => ({ eq: () => ({ maybeSingle: async () => ({ data: null, error: { message: "down" } }) }) }) }) } as unknown as Parameters<typeof readCustomerCheckRun>[0];
    vi.spyOn(console, "error").mockImplementation(() => {});
    expect(await readCustomerCheckRun(broken, NOW)).toBeNull();
    vi.restoreAllMocks();
  });

  it("staleness says when the engine last ran, and flags 12 hours", () => {
    expect(staleness(null, NOW)).toMatchObject({ stale: true, message: "The Threat Watch engine has never completed a run." });
    expect(staleness(ago(13), NOW)).toMatchObject({ stale: true, message: "The Threat Watch engine last completed a run 13 hours ago (limit 12)." });
    expect(staleness(ago(0.5), NOW)).toMatchObject({ stale: false, message: "The Threat Watch engine last completed a run under an hour ago." });
    expect(staleness(ago(1), NOW).message).toBe("The Threat Watch engine last completed a run 1 hour ago.");
    expect(staleness(ago(5), NOW).message).toBe("The Threat Watch engine last completed a run 5 hours ago.");
    expect(staleness(null, NOW, 12, "The vendor advisories check").message).toBe("The vendor advisories check has never completed a run.");
  });
});

describe("readRun / recordRun", () => {
  it("reads nothing before the first run, then what was recorded", async () => {
    const db = memoryDb();
    expect(await readRun(db.client, RUN_JOBS.engine)).toEqual({ row: null, migrationPending: false });
    expect(await recordRun(db.client, RUN_JOBS.engine, { startedAt: ago(1) })).toBeNull();
    expect(await recordRun(db.client, RUN_JOBS.engine, { succeededAt: ago(1), error: null })).toBeNull();
    expect(await recordRun(db.client, RUN_JOBS.engine, { error: "x".repeat(2000) })).toBeNull();
    const { row } = await readRun(db.client, RUN_JOBS.engine);
    expect(row).toMatchObject({ job: "engine", last_started_at: ago(1), last_success_at: ago(1) });
    expect(row!.last_error).toHaveLength(1000);
    expect(db.rows("threat_watch_runs")).toHaveLength(1);
  });

  it("is migration-pending tolerant, and throws or reports other failures", async () => {
    const db = memoryDb();
    db.fail({ table: "threat_watch_runs", op: "select", message: "missing", code: "42P01", once: true });
    expect(await readRun(db.client, RUN_JOBS.engine)).toEqual({ row: null, migrationPending: true });
    db.fail({ table: "threat_watch_runs", op: "select", message: "boom", once: true });
    await expect(readRun(db.client, RUN_JOBS.engine)).rejects.toThrow("Could not read the engine watermark: boom");
    db.fail({ table: "threat_watch_runs", op: "upsert", message: "boom" });
    expect(await recordRun(db.client, RUN_JOBS.engine, { startedAt: ago(1) })).toBe("Could not record the engine run: boom");
  });
});
