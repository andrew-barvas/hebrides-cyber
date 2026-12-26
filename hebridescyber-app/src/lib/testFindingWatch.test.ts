import { beforeEach, describe, expect, it, vi } from "vitest";
const m = vi.hoisted(() => ({ notify: vi.fn() }));
vi.mock("./engagementNotify", () => ({ notifyOwner: m.notify }));

import { alertReturnedFindings } from "./testFindingReturns";
import { watchFixed } from "./testFindingWatch";
import { memoryDb, type MemoryDb } from "./threatWatch/testDb";

const NOW = new Date("2027-01-10T08:00:00Z");
const RETESTED = "2027-01-01T00:00:00Z";
const seen = (over: Record<string, unknown> = {}) => ({ id: "l1", owner: "o", target_host: "app.example", check_id: "tls.expired", last_seen_at: "2027-01-05T00:00:00Z", resolved_at: null, ...over });
const fixed = (over: Record<string, unknown> = {}) => ({ id: "i1", host: "app.example", check_id: "tls.expired", retestedAt: RETESTED, ...over });

describe("watchFixed", () => {
  const state = async (row: Record<string, unknown> | null, f = fixed()) => (await watchFixed(memoryDb({ finding_lifecycle: row ? [row] : [] }).client, "o", [f])).get("i1") ?? null;

  it("is back when a scan after the retest saw it, and gone when a later scan looked and didn't", async () => {
    expect(await state(seen())).toEqual({ state: "returned", at: "2027-01-05T00:00:00Z" });
    expect(await state(seen({ resolved_at: "2027-01-06T00:00:00Z" }))).toEqual({ state: "clear", at: "2027-01-06T00:00:00Z" });
  });

  it("says nothing when no scan has answered since the retest", async () => {
    expect(await state(seen({ last_seen_at: "2026-12-20T00:00:00Z" }))).toBeNull();
    expect(await state(seen({ last_seen_at: "2026-12-01T00:00:00Z", resolved_at: "2026-12-20T00:00:00Z" }))).toBeNull();
    expect(await state(null)).toBeNull();
  });

  it("matches the same check on the same system of the same account only", async () => {
    expect(await state(seen({ target_host: "other.example" }))).toBeNull();
    expect(await state(seen({ owner: "someone" }))).toBeNull();
    expect(await state(seen(), fixed({ host: "APP.example" }))).toMatchObject({ state: "returned" });
  });

  it("doesn't ask about findings a scan can't see, and a failed read is an error", async () => {
    const d = memoryDb({ finding_lifecycle: [] });
    d.fail({ table: "finding_lifecycle", op: "select", message: "down" });
    expect((await watchFixed(d.client, "o", [fixed({ check_id: "manual:1234abcd" })])).size).toBe(0);
    await expect(watchFixed(d.client, "o", [fixed()])).rejects.toThrow(/down/);
  });
});

describe("alertReturnedFindings", () => {
  let d: MemoryDb;
  const run = (now = NOW) => alertReturnedFindings(d.client, now);
  beforeEach(() => {
    m.notify.mockReset().mockResolvedValue(true);
    d = memoryDb({
      engagements: [{ id: "e", owner: "o", reference: "HC-1", state: "reported" }],
      engagement_reports: [{ id: "r", engagement_id: "e", status: "published" }],
      engagement_report_items: [{ id: "i1", report_id: "r", host: "app.example", check_id: "tls.expired", severity: "high", title: "Secret detail", remediation: "", business_impact: "", included: true, outcome: "confirmed", retest_status: "fixed", retested_at: RETESTED }],
      engagement_findings: [],
      engagement_finding_work: [],
      engagement_finding_returns: [],
      finding_lifecycle: [seen()],
    });
  });

  it("tells the customer once, without naming the system or the weakness", async () => {
    expect(await run()).toEqual({ accounts: 1, returned: 1, sent: 1, errors: [] });
    expect(m.notify).toHaveBeenCalledTimes(1);
    const words = JSON.stringify(m.notify.mock.calls[0].slice(1));
    expect(words).toMatch(/may be back/);
    expect(words).not.toMatch(/app\.example|Secret detail|tls/);
    expect(await run()).toMatchObject({ returned: 1, sent: 0 });
    expect(m.notify).toHaveBeenCalledTimes(1);
  });

  it("tells them again if it goes and comes back", async () => {
    await run();
    Object.assign(d.rows("finding_lifecycle")[0], { resolved_at: "2027-01-12T00:00:00Z" });
    expect(await run()).toMatchObject({ returned: 0, sent: 0 });
    Object.assign(d.rows("finding_lifecycle")[0], { resolved_at: null, last_seen_at: "2027-02-01T00:00:00Z" });
    expect(await run()).toMatchObject({ returned: 1, sent: 1 });
    expect(m.notify).toHaveBeenCalledTimes(2);
  });

  it("tries again tomorrow when the email didn't go", async () => {
    m.notify.mockResolvedValueOnce(false);
    expect(await run()).toMatchObject({ sent: 0, errors: ["an email about a returned finding wasn't sent"] });
    expect(await run()).toMatchObject({ sent: 1, errors: [] });
  });

  it("a failed read is reported, and clears nothing", async () => {
    await run();
    d.fail({ table: "finding_lifecycle", op: "select", message: "down", once: true });
    expect((await run()).errors).toEqual(["down"]);
    expect(d.rows("engagement_finding_returns")[0].cleared_at ?? null).toBeNull();
    d.fail({ table: "engagements", op: "select", message: "gone" });
    await expect(run()).rejects.toThrow(/gone/);
  });
});
