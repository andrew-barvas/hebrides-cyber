import { beforeEach, describe, expect, it, vi } from "vitest";
const m = vi.hoisted(() => ({ notify: vi.fn() }));
vi.mock("./engagementNotify", () => ({ notifyOwner: m.notify }));

import { alertReturnedFindings } from "./testFindingReturns";
import { findReturned, loadWatchChoices, watchFixed } from "./testFindingWatch";
import { memoryDb, type MemoryDb } from "./threatWatch/testDb";

const NOW = new Date("2027-01-10T08:00:00Z");
const RETESTED = "2027-01-01T00:00:00Z";
const seen = (over: Record<string, unknown> = {}) => ({ id: "l1", owner: "o", target_host: "app.example", check_id: "tls.expired", first_seen_at: "2027-01-05T00:00:00Z", last_seen_at: "2027-01-08T00:00:00Z", resolved_at: null, ...over });
const fixed = (over: Record<string, unknown> = {}) => ({ id: "i1", engagementId: "e1", host: "app.example", check_id: "tls.expired", retestedAt: RETESTED, ...over });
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

const HAND = { check_id: "manual:1234abcd" };
/** The test's own record of something written by hand, watched by a scan check. */
const linked = (over: Record<string, unknown> = {}) => ({ id: "f1", engagement_id: "e1", owner: "o", status: "confirmed", host: "app.example", title: "Old certificate", severity: "high", watch_check_id: "tls.expired", ...HAND, ...over });

describe("a finding written by hand", () => {
  const back = async (row: Record<string, unknown>) => (await findReturned(memoryDb({ finding_lifecycle: [seen()], finding_triage: [], engagement_findings: [row] }).client, "o", [fixed(HAND)], NOW)).size;

  it("is back when the scan check chosen for it is, on the same system and test", async () => {
    expect(await back(linked())).toBe(1);
    for (const over of [{ watch_check_id: null }, { engagement_id: "e2" }, { host: "other.example" }, { owner: "someone" }, { watch_check_id: "headers.csp-absent" }]) expect(await back(linked(over)), JSON.stringify(over)).toBe(0);
  });
});

describe("watchFixed", () => {
  const scan = (n: number, day: string, over: Record<string, unknown> = {}) => ({ id: `s${n}`, owner: "o", status: "completed", target_url: "https://app.example", created_at: `2027-01-${day}T00:00:00.000Z`, ...over });
  const result = (n: number, results: unknown = { tls: { status: "ok" }, findings: [] }) => ({ id: `r${n}`, scan_id: `s${n}`, results });
  const look = async (tables: Record<string, Array<Record<string, unknown>>>, f = fixed()) => (await watchFixed(memoryDb({ finding_lifecycle: [], finding_triage: [], engagement_findings: [], scans: [], scan_results: [], ...tables }).client, "o", [f], NOW)).get("i1");

  it("says what the scan reports now", async () => {
    expect(await look({ finding_lifecycle: [seen()] })).toEqual({ state: "back", at: "2027-01-05T00:00:00Z" });
    expect(await look({ finding_lifecycle: [seen({ first_seen_at: "2026-11-01T00:00:00Z" })] })).toEqual({ state: "still_reported", at: null });
    expect(await look({ finding_lifecycle: [seen()], finding_triage: [triage()] })).toEqual({ state: "set_aside", at: null });
  });

  it("gives the date of the last scan that could have seen it, and didn't", async () => {
    expect(await look({ scans: [scan(1, "03"), scan(2, "06")], scan_results: [result(1), result(2)] })).toEqual({ state: "not_seen", at: "2027-01-06T00:00:00.000Z" });
    // The newest one's check failed, so the one before it is the last that looked.
    expect(await look({ scans: [scan(1, "03"), scan(2, "06")], scan_results: [result(1), result(2, { tls: { status: "error" }, findings: [] })] })).toEqual({ state: "not_seen", at: "2027-01-03T00:00:00.000Z" });
  });

  it("never counts a scan that couldn't have seen it", async () => {
    const none = { state: "not_looked", at: null };
    expect(await look({})).toEqual(none);
    expect(await look({ scans: [scan(1, "03")], scan_results: [result(1, { tls: { status: "error" }, findings: [] })] })).toEqual(none);
    for (const over of [{ target_url: "https://app.example.org" }, { owner: "someone" }, { status: "failed" }, { created_at: "2026-12-30T00:00:00.000Z" }]) expect(await look({ scans: [scan(1, "03", over)], scan_results: [result(1)] }), JSON.stringify(over)).toEqual(none);
  });

  it("says it doesn't know when a scan's results are gone, or it was seen under another name", async () => {
    const unknown = { state: "unknown", at: null };
    expect(await look({ scans: [scan(1, "03")] })).toEqual(unknown);
    expect(await look({ scans: [scan(1, "03")], scan_results: [result(1, { findings: [{ checkId: "deep-tls.x", corroboratedBy: [{ checkId: "tls.expired" }] }] })] })).toEqual(unknown);
    expect(await look({ scans: [scan(1, "03")], scan_results: [result(1)] }, fixed({ retestedAt: null }))).toEqual(unknown);
  });

  it("doesn't say nothing has looked when there were scans it didn't open", async () => {
    const days = ["02", "03", "04", "05", "06", "07"];
    expect(await look({ scans: days.map((d, n) => scan(n, d)), scan_results: days.map((_d, n) => result(n, { tls: { status: "error" }, findings: [] })) })).toEqual({ state: "unknown", at: null });
  });

  it("says a finding written by hand isn't watched, until a check is chosen", async () => {
    const tables = { scans: [scan(1, "03")], scan_results: [result(1)] };
    expect(await look(tables, fixed(HAND))).toEqual({ state: "unwatched", at: null });
    expect(await look({ ...tables, engagement_findings: [linked()] }, fixed(HAND))).toEqual({ state: "not_seen", at: "2027-01-03T00:00:00.000Z" });
  });

  it("throws when the scans can't be read", async () => {
    const d = memoryDb({ finding_lifecycle: [], finding_triage: [], scans: [scan(1, "03")], scan_results: [] });
    for (const table of ["scans", "scan_results", "finding_lifecycle"]) {
      d.fail({ table, op: "select", message: `no ${table}`, once: true });
      await expect(watchFixed(d.client, "o", [fixed()], NOW)).rejects.toThrow(`no ${table}`);
    }
  });
});

describe("loadWatchChoices", () => {
  it("offers confirmed findings written by hand, and only what a scan has reported on those systems", async () => {
    const d = memoryDb({
      engagement_findings: [linked(), linked({ id: "f2", status: "draft" }), linked({ id: "f3", check_id: "headers.csp-absent" }), linked({ id: "f4", severity: "info" }), linked({ id: "f5", engagement_id: "e2" })],
      finding_lifecycle: [seen({ title: "Expired certificate" }), seen({ id: "l2", title: "X", target_host: "other.example" }), seen({ id: "l3", title: "X", owner: "someone" })],
    });
    expect(await loadWatchChoices(d.client, { id: "e1", owner: "o" })).toEqual({
      findings: [{ id: "f1", host: "app.example", title: "Old certificate", severity: "high", watch_check_id: "tls.expired" }],
      checks: [{ host: "app.example", check_id: "tls.expired", title: "Expired certificate", last_seen_at: "2027-01-08T00:00:00Z" }],
    });
  });
});

describe("alertReturnedFindings", () => {
  let d: MemoryDb;
  const run = () => alertReturnedFindings(d.client);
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
