import { beforeEach, describe, expect, it, vi } from "vitest";
import { memoryDb, type MemoryDb } from "./threatWatch/testDb";

const m = vi.hoisted(() => ({ notify: vi.fn(), risks: vi.fn(), dates: vi.fn() }));
vi.mock("./engagementNotify", () => ({ notifyOwner: m.notify }));
vi.mock("./engagementRisks", () => ({ loadRisks: m.risks }));
vi.mock("./engagementFixDates", () => ({ loadFixDates: m.dates }));

import { dueReminders, sendFixDateReminders, type ReminderFacts } from "./fixDateReminders";

const NOW = new Date("2027-01-10T07:52:00Z");
const facts = (over: Partial<ReminderFacts> = {}): ReminderFacts => ({ fixDates: [], risks: [], ...over });
const keys = (over: Partial<ReminderFacts>, now = NOW) => dueReminders(facts(over), now).map((d) => d.key);
const fix = (dueOn: string, over: object = {}) => ({ id: "f1", fixed: false, agreed: { dueOn, late: dueOn < "2027-01-10" }, ...over });
const risk = (reviewOn: string | null, over: object = {}) => ({ id: "f1", fixed: false, accepted: reviewOn ? { reviewOn } : null, ...over });

describe("dueReminders", () => {
  it("says an agreed fix date is a week away, and then that it has passed", () => {
    expect(keys({ fixDates: [fix("2027-01-17"), fix("2027-01-18", { id: "f2" })] })).toEqual(["fix:2027-01-17"]);
    expect(keys({ fixDates: [fix("2027-01-09")] })).toEqual(["late:2027-01-09"]);
    // Long gone before we ever wrote about it: the page says so already.
    expect(keys({ fixDates: [fix("2026-12-01")] })).toEqual([]);
    expect(keys({ fixDates: [fix("2027-01-12", { fixed: true })] })).toEqual([]);
    // They've decided not to fix it for now.
    expect(keys({ fixDates: [fix("2027-01-12")], risks: [risk("2027-06-01")] })).toEqual([]);
  });

  it("says an accepted risk is due for another look, and counts those on the same day together", () => {
    const [one] = dueReminders(facts({ risks: [risk("2027-01-15"), risk("2027-01-15", { id: "f2" }), risk("2027-02-15", { id: "f3" })] }), NOW);
    expect(one).toEqual({ key: "risk:2027-01-15", what: "accepted risks to review by 15 January 2027", line: "2 findings you decided not to fix for now are due for another look by 15 January 2027. After that they go back on your work list." });
  });
});

describe("sendFixDateReminders", () => {
  let d: MemoryDb;
  const run = () => sendFixDateReminders(d.client, NOW);
  beforeEach(() => {
    m.notify.mockReset().mockResolvedValue(true);
    m.risks.mockReset().mockResolvedValue({ ok: true, data: [risk("2027-01-15", { title: "Secret detail", host: "app.example" })] });
    m.dates.mockReset().mockResolvedValue({ ok: true, data: [fix("2027-01-12", { id: "f2" })] });
    d = memoryDb({
      engagements: [
        { id: "e", owner: "o", reference: "HC-1", state: "reported" },
        { id: "x", owner: "o", reference: "HC-2", state: "aborted" },
      ],
      engagement_reminders: [], notices: [],
    });
  });

  it("sends one email for a test, once, without naming a system or a weakness", async () => {
    expect(await run()).toEqual({ tests: 1, sent: 1, errors: [] });
    expect(m.notify).toHaveBeenCalledTimes(1);
    const [, owner, subject, detail, path] = m.notify.mock.calls[0];
    expect([owner, subject, path]).toEqual(["o", "Engagement HC-1: 2 dates coming up", "/dashboard/engagements/e"]);
    expect(detail).toMatch(/12 January 2027.*15 January 2027/);
    expect(detail).not.toMatch(/Secret|app\.example/);
    expect(d.rows("notices")).toEqual([expect.objectContaining({ owner: "o", kind: "engagement" })]);
    expect(await run()).toEqual({ tests: 1, sent: 0, errors: [] });
    expect(m.notify).toHaveBeenCalledTimes(1);
  });

  it("tries again tomorrow when the email didn't go", async () => {
    m.notify.mockResolvedValueOnce(false);
    expect(await run()).toMatchObject({ sent: 0, errors: ["a penetration test reminder wasn't sent"] });
    expect(d.rows("notices")).toEqual([]);
    expect(await run()).toMatchObject({ sent: 1, errors: [] });
  });

  it("reports a failed read, and carries on with the next test", async () => {
    d.tables.engagements.push({ ...d.tables.engagements[0], id: "e2", reference: "HC-3" });
    m.dates.mockResolvedValueOnce({ ok: false, error: { message: "down" } });
    expect(await run()).toEqual({ tests: 2, sent: 1, errors: ["down"] });
    d.fail({ table: "engagements", op: "select", message: "gone" });
    await expect(run()).rejects.toThrow(/gone/);
  });
});
