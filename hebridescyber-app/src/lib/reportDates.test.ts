// When a scheduled report next goes out.
import { describe, expect, it } from "vitest";
import { dueAtNewFrequency, markReportSent, type ReportFrequency } from "./scheduledReports";
import { memoryDb } from "./threatWatch/testDb";

const world = (row: Record<string, unknown> = {}) => memoryDb({ scheduled_reports: [{ id: "r1", owner: "o1", kind: "scan", frequency: "daily", last_sent: null, next_due: null, ...row }] });

async function nextDue(frequency: ReportFrequency, sentAt: string, due: string | null = null) {
  const db = world();
  await markReportSent(db.client, "r1", frequency, new Date(sentAt), due);
  return db.rows("scheduled_reports")[0].next_due;
}

describe("the next due date", () => {
  it.each([
    ["2027-01-31T09:00:00.000Z", "2027-02-28T09:00:00.000Z"],
    ["2028-01-30T09:00:00.000Z", "2028-02-29T09:00:00.000Z"],
    ["2026-12-31T09:00:00.000Z", "2027-01-31T09:00:00.000Z"],
    ["2026-05-31T09:00:00.000Z", "2026-06-30T09:00:00.000Z"],
    ["2026-05-12T09:00:00.000Z", "2026-06-12T09:00:00.000Z"],
  ])("monthly from %s is %s, never skipping a month", async (sent, due) => {
    expect(await nextDue("monthly", sent)).toBe(due);
  });

  it("keeps a daily report at its own time when a run was late", async () => {
    expect(await nextDue("daily", "2026-12-20T09:50:00.000Z", "2026-12-20T09:15:00.000Z")).toBe("2026-12-21T09:15:00.000Z");
  });

  it("doesn't send a daily report twice in a day because yesterday's was hours late", async () => {
    expect(await nextDue("daily", "2026-12-21T08:15:00.000Z", "2026-12-20T09:00:00.000Z")).toBe("2026-12-22T08:15:00.000Z");
  });

  it("starts afresh after a long gap rather than sending the missed ones", async () => {
    expect(await nextDue("daily", "2026-12-20T09:50:00.000Z", "2026-12-01T09:15:00.000Z")).toBe("2026-12-21T09:50:00.000Z");
  });

  it("is always ahead", async () => {
    for (const f of ["daily", "weekly", "monthly"] as const)
      for (let h = 0; h < 60; h += 7) {
        const due = new Date(Date.parse("2027-01-31T10:00:00Z") - h * 3_600_000).toISOString();
        expect(Date.parse((await nextDue(f, "2027-01-31T10:00:00.000Z", due)) as string), `${f} ${h}h late`).toBeGreaterThan(Date.parse("2027-01-31T10:00:00Z"));
      }
  });
});

describe("changing how often it goes out", () => {
  const change = async (row: Record<string, unknown>, to: ReportFrequency) => {
    const r = await dueAtNewFrequency(world(row).client, { id: "r1", ownerId: "o1", kind: "scan" }, to);
    return r.ok ? r.patch : r.error.message;
  };

  it("counts from the last one sent", async () => {
    const sent = { last_sent: "2026-12-20T09:00:00.000Z" };
    expect(await change({ ...sent, frequency: "monthly", next_due: "2027-01-20T09:00:00.000Z" }, "daily")).toEqual({ frequency: "daily", next_due: "2026-12-21T09:00:00.000Z" });
    expect(await change({ ...sent, frequency: "daily", next_due: "2026-12-21T09:00:00.000Z" }, "monthly")).toEqual({ frequency: "monthly", next_due: "2027-01-20T09:00:00.000Z" });
  });

  it("leaves the date alone when nothing changed, or none has gone yet", async () => {
    expect(await change({ frequency: "daily", last_sent: "2026-12-20T09:00:00.000Z" }, "daily")).toEqual({ frequency: "daily" });
    expect(await change({ frequency: "daily", last_sent: null }, "weekly")).toEqual({ frequency: "weekly" });
  });

  it("says so when the report can't be read", async () => {
    const db = world();
    db.fail({ table: "scheduled_reports", op: "select", message: "timeout" });
    expect(await dueAtNewFrequency(db.client, { id: "r1", ownerId: "o1", kind: "scan" }, "weekly")).toMatchObject({ ok: false });
  });
});
