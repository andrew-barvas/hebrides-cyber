import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
const m = vi.hoisted(() => ({ send: vi.fn(), audit: vi.fn(), monitor: vi.fn() }));
vi.mock("./plainEmail", () => ({ sendPlainEmail: m.send }));
vi.mock("./audit", () => ({ logAuditEvent: m.audit }));
vi.mock("./startMonitoring", () => ({ startMonitoring: m.monitor }));

import { memoryDb } from "./threatWatch/testDb";
import { deleteOldTrialSites, loadTrial, remindEndingTrials, startTrial, trialLastDay, trialSiteKey, trialsOffered } from "./trial";

const NOW = new Date("2027-01-10T08:00:00Z");
const proof = (domain: string, over = {}) => ({ id: `v-${domain}`, owner: "ann", domain, verified_at: "2027-01-01T00:00:00Z", expires_at: "2027-04-01T00:00:00Z", ...over });
const seed = (tables: Record<string, Record<string, unknown>[]> = {}) => {
  const d = memoryDb({ users: [{ id: "ann", email: "ann@example.test", is_admin: false }], subscriptions: [], trials: [], assets: [], verifications: [proof("shop.example")], ...tables });
  d.functions.start_trial = vi.fn(() => "started");
  return d;
};

beforeEach(() => {
  vi.useFakeTimers({ now: NOW, toFake: ["Date"] });
  m.send.mockReset().mockResolvedValue(true);
  m.audit.mockReset().mockResolvedValue(undefined);
  m.monitor.mockReset().mockResolvedValue({ status: "monitored", added: ["shop.example"], limit: 1 });
  vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe("the offer", () => {
  it("is off unless the setting is exactly true", () => {
    expect(trialsOffered({ TRIALS_ENABLED: "true" })).toBe(true);
    for (const v of [undefined, "", "false", "1"]) expect(trialsOffered({ TRIALS_ENABLED: v })).toBe(false);
  });

  it("gives 14 full days after today, by the UK date, across a clock change", () => {
    expect(trialLastDay(new Date("2027-01-10T08:00:00Z"))).toBe("2027-01-24");
    expect(trialLastDay(new Date("2027-06-30T23:30:00Z"))).toBe("2027-07-15"); // already 1 July in the UK
    expect(trialLastDay(new Date("2027-03-20T23:30:00Z"))).toBe("2027-04-03");
  });

  it("counts a website once, whichever of its addresses is used, but not a shared host's other customers", () => {
    expect(trialSiteKey("www.shop.co.uk")).toBe("shop.co.uk");
    expect(trialSiteKey("Blog.Shop.co.uk")).toBe("shop.co.uk");
    expect(trialSiteKey("ann.github.io")).not.toBe(trialSiteKey("bob.github.io"));
    expect(trialSiteKey("203.0.113.9")).toBe("203.0.113.9");
  });
});

describe("loadTrial", () => {
  it("offers a trial of each site with a current proof", async () => {
    const d = seed({ verifications: [proof("shop.example"), proof("old.example", { expires_at: "2027-01-09T00:00:00Z" }), proof("new.example", { verified_at: null, expires_at: null }), proof("theirs.example"), { ...proof("bob.example"), owner: "bob" }], assets: [{ id: "a1", owner: "ann", kind: "web_host", asset_key: "theirs.example", ownership_mark: "third_party" }] });
    expect(await loadTrial(d.client, "ann")).toEqual({ available: true, days: 14, sites: ["shop.example"] });
  });

  it("offers it with no sites yet, so they can prove one first", async () => {
    expect(await loadTrial(seed({ verifications: [] }).client, "ann")).toEqual({ available: true, days: 14, sites: [] });
  });

  it.each([
    ["has had a plan, even one that ended", { subscriptions: [{ id: "s", owner: "ann", plan: "basic", status: "cancelled", source: "stripe" }] }],
    ["is one of our admins", { users: [{ id: "ann", email: "a@example.test", is_admin: true }] }],
  ])("offers nothing to an account that %s", async (_n, tables) => {
    expect(await loadTrial(seed(tables).client, "ann")).toEqual({ available: false });
  });

  it.each(["users", "subscriptions", "verifications", "assets"])("throws when %s can't be read, rather than guessing", async (table) => {
    const d = seed();
    d.fail({ table, op: "select", message: "down" });
    await expect(loadTrial(d.client, "ann")).rejects.toThrow("down");
  });
});

describe("startTrial", () => {
  it("starts Pro for one site until its last day, and starts watching it", async () => {
    const d = seed();
    expect(await startTrial(d.client, "ann", "shop.example", NOW)).toEqual({ status: "started", endsOn: "2027-01-24", monitored: true });
    expect(d.functions.start_trial).toHaveBeenCalledWith({ p_owner: "ann", p_site: "shop.example", p_plan: "pro", p_ends_on: "2027-01-24" });
    expect(m.monitor).toHaveBeenCalledWith(d.client, "ann", { via: "trial", domain: "shop.example" });
    expect(m.audit).toHaveBeenCalledWith(d.client, expect.objectContaining({ ownerId: "ann", action: "trial.started", metadata: { domain: "shop.example", ends_on: "2027-01-24" } }));
  });

  it("needs a current proof of that exact site", async () => {
    const d = seed();
    expect(await startTrial(d.client, "ann", "other.example", NOW)).toEqual({ status: "not_proved" });
    expect(d.functions.start_trial).not.toHaveBeenCalled();
  });

  it.each(["had_plan", "site_used"])("passes on %s from the database, and starts nothing", async (answer) => {
    const d = seed();
    d.functions.start_trial = () => answer;
    expect(await startTrial(d.client, "ann", "shop.example", NOW)).toEqual({ status: answer });
    expect(m.monitor).not.toHaveBeenCalled();
    expect(m.audit).not.toHaveBeenCalled();
  });

  it("says so when the trial started but the scans didn't", async () => {
    m.monitor.mockRejectedValue(new Error("down"));
    expect(await startTrial(seed().client, "ann", "shop.example", NOW)).toMatchObject({ status: "started", monitored: false });
  });

  it("throws on a failed or unknown answer", async () => {
    const d = seed();
    d.functions.start_trial = () => null;
    await expect(startTrial(d.client, "ann", "shop.example", NOW)).rejects.toThrow("unexpected");
    d.fail({ table: "rpc", op: "start_trial", message: "down" });
    await expect(startTrial(d.client, "ann", "shop.example", NOW)).rejects.toThrow("down");
  });
});

describe("deleteOldTrialSites", () => {
  const sites = () => seed({ trial_sites: [{ site_hash: "old", started_at: "2026-01-09T00:00:00Z" }, { site_hash: "recent", started_at: "2026-01-11T00:00:00Z" }] });

  it("forgets a website a year after its trial started", async () => {
    const d = sites();
    expect(await deleteOldTrialSites(d.client, NOW)).toEqual({ deleted: 1, error: null });
    expect(d.rows("trial_sites").map((r) => r.site_hash)).toEqual(["recent"]);
  });

  it("reports a failure, but not a table that isn't there yet", async () => {
    const d = sites();
    d.fail({ table: "trial_sites", op: "delete", message: "down" });
    expect(await deleteOldTrialSites(d.client, NOW)).toEqual({ deleted: 0, error: "down" });
    const before = sites();
    before.fail({ table: "trial_sites", op: "delete", message: "no such table", code: "PGRST205" });
    expect(await deleteOldTrialSites(before.client, NOW)).toEqual({ deleted: 0, error: null });
  });
});

describe("remindEndingTrials", () => {
  const running = (ends_on: string, over = {}, sub = {}) =>
    seed({ trials: [{ owner: "ann", site: "shop.example", ends_on, reminded_at: null, ...over }], subscriptions: [{ id: "s", owner: "ann", plan: "pro", status: "active", source: "trial", plan_ends_on: ends_on, ...sub }] });

  it("emails once, in the last three days", async () => {
    expect(await remindEndingTrials(running("2027-01-14").client, NOW)).toBe(0);
    const d = running("2027-01-13");
    expect(await remindEndingTrials(d.client, NOW)).toBe(1);
    expect(await remindEndingTrials(d.client, NOW)).toBe(0);
    expect(m.send).toHaveBeenCalledTimes(1);
    const [to, subject, text] = m.send.mock.calls[0];
    expect(to).toBe("ann@example.test");
    expect(subject).toBe("Your free trial ends on 13 January 2027");
    expect(text).toMatch(/nothing to pay or cancel/);
    expect(text).toContain("/pricing");
  });

  it.each([
    ["has since paid", {}, { source: "stripe" }],
    ["has already ended", {}, { status: "cancelled" }],
    ["was told", { reminded_at: "2027-01-10T01:00:00Z" }, {}],
  ])("leaves alone someone who %s", async (_n, trial, sub) => {
    expect(await remindEndingTrials(running("2027-01-12", trial, sub).client, NOW)).toBe(0);
    expect(m.send).not.toHaveBeenCalled();
  });

  it("tries again next time when the email didn't go, naming nobody", async () => {
    const d = running("2027-01-12");
    m.send.mockResolvedValueOnce(false);
    const err = await remindEndingTrials(d.client, NOW).catch((e: Error) => e.message);
    expect(err).toMatch(/1 trial reminder/);
    expect(err).not.toMatch(/ann|shop/);
    expect(d.rows("trials")[0].reminded_at).toBeNull();
    expect(await remindEndingTrials(d.client, NOW)).toBe(1);
  });
});
