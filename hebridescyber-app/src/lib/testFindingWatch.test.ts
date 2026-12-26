import { beforeEach, describe, expect, it, vi } from "vitest";
const m = vi.hoisted(() => ({ notify: vi.fn() }));
vi.mock("./engagementNotify", () => ({ notifyOwner: m.notify }));

import { alertReturnedFindings } from "./testFindingReturns";
import { findReturned } from "./testFindingWatch";
import { memoryDb, type MemoryDb } from "./threatWatch/testDb";

const NOW = new Date("2027-01-10T08:00:00Z");
const RETESTED = "2027-01-01T00:00:00Z";
const seen = (over: Record<string, unknown> = {}) => ({ id: "l1", owner: "o", target_host: "app.example", check_id: "tls.expired", first_seen_at: "2027-01-05T00:00:00Z", last_seen_at: "2027-01-08T00:00:00Z", resolved_at: null, ...over });
const fixed = (over: Record<string, unknown> = {}) => ({ id: "i1", host: "app.example", check_id: "tls.expired", retestedAt: RETESTED, ...over });
const triage = (over: Record<string, unknown> = {}) => ({ id: "t", owner: "o", target_host: "app.example", check_id: "tls.expired", state: "false_positive", reason: "Not ours", expires_at: null, ...over });

describe("findReturned", () => {
  const back = async (row: Record<string, unknown>, f = fixed(), triaged: Array<Record<string, unknown>> = []) => (await findReturned(memoryDb({ finding_lifecycle: [row], finding_triage: triaged }).client, "o", [f], NOW)).get("i1") ?? null;

  it("is back when a scan first saw it after the retest, dated from then however often it is seen", async () => {
    expect(await back(seen())).toEqual({ at: "2027-01-05T00:00:00Z", seenAt: "2027-01-08T00:00:00Z" });
    expect(await back(seen({ resolved_at: "2027-01-09T00:00:00Z" }))).toBeNull();
  });

  it("isn't back when the scanner never stopped reporting it", async () => {
    expect(await back(seen({ first_seen_at: "2026-11-01T00:00:00Z" }))).toBeNull();
  });

  it("needs a retest date, and the same check on the same system of the same account", async () => {
    expect(await back(seen(), fixed({ retestedAt: null }))).toBeNull();
    expect(await back(seen({ target_host: "other.example" }))).toBeNull();
    expect(await back(seen({ owner: "someone" }))).toBeNull();
    expect(await back(seen(), fixed({ host: "APP.example" }))).not.toBeNull();
  });

  it("follows what they decided about the scan's finding, until that runs out", async () => {
    expect(await back(seen(), fixed(), [triage()])).toBeNull();
    expect(await back(seen(), fixed(), [triage({ state: "snoozed", expires_at: "2027-01-09T00:00:00Z" })])).not.toBeNull();
  });

  it("doesn't ask about findings a scan can't see, and a failed read is an error", async () => {
    const d = memoryDb({ finding_lifecycle: [seen()], finding_triage: [] });
    d.fail({ table: "finding_triage", op: "select", message: "no triage", once: true });
    await expect(findReturned(d.client, "o", [fixed()], NOW)).rejects.toThrow(/no triage/);
    d.fail({ table: "finding_lifecycle", op: "select", message: "down" });
    expect((await findReturned(d.client, "o", [fixed({ check_id: "manual:1234abcd" })], NOW)).size).toBe(0);
    await expect(findReturned(d.client, "o", [fixed()], NOW)).rejects.toThrow(/down/);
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
      finding_triage: [],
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

  it("tells them again when it goes and comes back, but not when it is only quiet for a few days", async () => {
    await run();
    const row = d.rows("finding_lifecycle")[0];
    Object.assign(row, { resolved_at: "2027-01-12T00:00:00Z" });
    expect(await run()).toMatchObject({ returned: 0, sent: 0 });
    Object.assign(row, { resolved_at: null, last_seen_at: "2027-01-14T00:00:00Z" });
    expect(await run()).toMatchObject({ returned: 1, sent: 0 });
    Object.assign(row, { first_seen_at: "2027-02-01T00:00:00Z", last_seen_at: "2027-02-01T00:00:00Z" });
    expect(await run()).toMatchObject({ returned: 1, sent: 1 });
    expect(m.notify).toHaveBeenCalledTimes(2);
  });

  it("says nothing about one for information only, which is never on the work list", async () => {
    Object.assign(d.rows("engagement_report_items")[0], { severity: "info" });
    expect(await run()).toMatchObject({ returned: 0, sent: 0 });
  });

  it("tries again tomorrow when the email didn't go", async () => {
    m.notify.mockResolvedValueOnce(false);
    expect(await run()).toMatchObject({ sent: 0, errors: ["an email about a returned finding wasn't sent"] });
    expect(await run()).toMatchObject({ sent: 1, errors: [] });
  });

  it("a failed read is reported", async () => {
    await run();
    d.fail({ table: "finding_lifecycle", op: "select", message: "down", once: true });
    expect((await run()).errors).toEqual(["down"]);
    d.fail({ table: "engagements", op: "select", message: "gone" });
    await expect(run()).rejects.toThrow(/gone/);
  });
});
