import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
const m = vi.hoisted(() => ({ send: vi.fn(), audit: vi.fn() }));
vi.mock("./plainEmail", () => ({ sendPlainEmail: m.send }));
vi.mock("./audit", () => ({ logAuditEvent: m.audit }));

import { applySiteLimits, chooseMonitoredSites, readRunningSites } from "./siteLimits";
import { memoryDb } from "./threatWatch/testDb";

const NOW = new Date("2027-01-10T08:00:00Z");
const site = (n: number, over = {}) => ({ id: `s${n}`, owner: "ann", target_url: `https://site-${n}.example`, created_at: `2026-0${n}-01T00:00:00Z`, paused_at: null, pause_told_at: null, ...over });
const seed = (plan = "pro", sites = [1, 2, 3, 4, 5].map((n) => site(n)), status = "active") =>
  memoryDb({
    subscriptions: [{ id: "sub", owner: "ann", plan, status }],
    monitored_targets: [...sites, { ...site(9), id: "b1", owner: "bob" }],
    users: [{ id: "ann", email: "ann@example.test" }],
  });
type Db = ReturnType<typeof seed>;
const running = (d: Db) => d.rows("monitored_targets").filter((t) => t.owner === "ann" && !t.paused_at).map((t) => t.id).sort();

beforeEach(() => {
  m.send.mockReset().mockResolvedValue(true);
  m.audit.mockReset();
  vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => {
  vi.restoreAllMocks();
});

describe("applySiteLimits", () => {
  it("pauses the newest sites over the plan's limit, deletes nothing, and says so once", async () => {
    const d = seed();
    expect(await applySiteLimits(d.client, NOW)).toEqual({ paused: 2, resumed: 0, errors: [] });
    expect(running(d)).toEqual(["s1", "s2", "s3"]);
    expect(d.rows("monitored_targets")).toHaveLength(6);
    expect(m.send).toHaveBeenCalledTimes(1);
    const [to, , text] = m.send.mock.calls[0];
    expect(to).toBe("ann@example.test");
    expect(text).toMatch(/site-4\.example/);
    expect(text).toMatch(/Nothing has been deleted/);
    expect(await applySiteLimits(d.client, NOW)).toEqual({ paused: 0, resumed: 0, errors: [] });
    expect(m.send).toHaveBeenCalledTimes(1);
    expect(m.audit.mock.calls.map((c) => c[1].action)).toEqual(["monitored_target.paused", "monitored_target.paused"]);
  });

  it("covers one site on a trial, whatever the plan covers", async () => {
    const d = seed();
    Object.assign(d.rows("subscriptions")[0], { source: "trial" });
    await applySiteLimits(d.client, NOW);
    expect(running(d)).toEqual(["s1"]);
    expect(await chooseMonitoredSites(d.client, "ann", ["s1", "s2"], NOW)).toEqual({ status: "wrong_number", places: 1 });
  });

  it("starts paused sites again when the plan has room, oldest first", async () => {
    const d = seed("basic");
    await applySiteLimits(d.client, NOW);
    expect(running(d)).toEqual(["s1"]);
    Object.assign(d.rows("subscriptions")[0], { plan: "pro" });
    expect(await applySiteLimits(d.client, NOW)).toMatchObject({ paused: 0, resumed: 2 });
    expect(running(d)).toEqual(["s1", "s2", "s3"]);
  });

  it("leaves a plan that has ended alone: nothing of theirs is scanned anyway", async () => {
    const d = seed("pro", undefined, "past_due");
    expect(await applySiteLimits(d.client, NOW)).toEqual({ paused: 0, resumed: 0, errors: [] });
    expect(running(d)).toHaveLength(5);
  });

  it("reports an email that didn't go, naming no address or site, and the next run sends it", async () => {
    m.send.mockResolvedValueOnce(false);
    const d = seed();
    const { paused, errors } = await applySiteLimits(d.client, NOW);
    expect(paused).toBe(2);
    expect(errors).toHaveLength(1);
    expect(errors[0]).not.toMatch(/example/);
    expect(await applySiteLimits(d.client, NOW)).toEqual({ paused: 0, resumed: 0, errors: [] });
    expect(m.send).toHaveBeenCalledTimes(2);
    await applySiteLimits(d.client, NOW);
    expect(m.send).toHaveBeenCalledTimes(2);
  });

  it("says how things really are when a plan shrinks twice, whichever sites they chose", async () => {
    const d = seed();
    await applySiteLimits(d.client, NOW);
    await chooseMonitoredSites(d.client, "ann", ["s3", "s4", "s5"], NOW);
    Object.assign(d.rows("subscriptions")[0], { plan: "basic" });
    await applySiteLimits(d.client, NOW);
    expect(running(d)).toEqual(["s3"]);
    const text = m.send.mock.calls.at(-1)![2] as string;
    expect(text).toMatch(/covers 1 site, and you have 5/);
    expect(text).toMatch(/still scanning:\n\n- site-3\.example\n\nScheduled/);
    expect(text).toMatch(/site-1\.example/);
  });

  it("does nothing before the migration, and a failed read is an error", async () => {
    const d = seed();
    d.fail({ table: "monitored_targets", op: "select", message: "column does not exist", code: "42703", once: true });
    expect(await applySiteLimits(d.client, NOW)).toEqual({ paused: 0, resumed: 0, errors: [] });
    d.fail({ table: "monitored_targets", op: "select", message: "down" });
    await expect(applySiteLimits(d.client, NOW)).rejects.toThrow(/down/);
  });
});

describe("readRunningSites", () => {
  it("leaves out paused sites, reads them all before the migration, and throws on a failed read", async () => {
    const d = seed("pro", [site(1), site(2, { paused_at: NOW.toISOString() })]);
    const read = async () => (await readRunningSites<{ id: string }>(d.client, ["ann"], "id, target_url")).map((t) => t.id);
    expect(await read()).toEqual(["s1"]);
    d.fail({ table: "monitored_targets", op: "select", message: "column does not exist", code: "42703", once: true });
    expect(await read()).toEqual(["s1", "s2"]);
    d.fail({ table: "monitored_targets", op: "select", message: "down" });
    await expect(read()).rejects.toThrow(/down/);
  });
});

describe("chooseMonitoredSites", () => {
  it("swaps which sites run, and the next hourly run keeps the choice", async () => {
    const d = seed();
    await applySiteLimits(d.client, NOW);
    expect(await chooseMonitoredSites(d.client, "ann", ["s1", "s4", "s5"], NOW)).toEqual({ status: "ok" });
    expect(running(d)).toEqual(["s1", "s4", "s5"]);
    expect(await applySiteLimits(d.client, NOW)).toMatchObject({ paused: 0, resumed: 0 });
    expect(running(d)).toEqual(["s1", "s4", "s5"]);
    expect(m.send).toHaveBeenCalledTimes(1); // about the first pause, not their own choice
  });

  it("takes exactly as many as the plan covers, and only this account's", async () => {
    const d = seed();
    for (const keep of [["s1"], ["s1", "s2", "s3", "s4"], ["s1", "s1", "s2"]]) expect(await chooseMonitoredSites(d.client, "ann", keep, NOW)).toEqual({ status: "wrong_number", places: 3 });
    expect(await chooseMonitoredSites(d.client, "ann", ["s1", "s2", "b1"], NOW)).toEqual({ status: "not_found" });
    expect(running(d)).toHaveLength(5);
    expect(d.rows("monitored_targets").find((t) => t.id === "b1")!.paused_at).toBeNull();
  });

  it("needs a running plan", async () => {
    expect(await chooseMonitoredSites(seed("pro", undefined, "cancelled").client, "ann", ["s1", "s2", "s3"], NOW)).toEqual({ status: "no_plan" });
  });
});
