import { describe, expect, it, vi } from "vitest";
import type { Pulse } from "./pulse";
import { loadPulseTrend, pulseDay, recordPulseDays } from "./pulseHistory";
import { memoryDb } from "./threatWatch/testDb";

const NOW = new Date("2026-12-26T08:00:00Z");
const pulse = (over: Partial<Pulse> = {}): Pulse => ({
  generatedAt: NOW.toISOString(),
  sites: { monitored: 3, checkedRecently: 2, notChecked: 1, foundNotMonitored: 4 },
  findings: { open: 12, critical: 1, high: 2, info: 0, knownExploited: 0, overdue: 3, inProgress: 1, accepted: 0, setAside: 0, complete: true },
  certificates: { expired: 0, expiringSoon: 1, unknown: 0 },
  uptime: null,
  threats: { exposed: 2, unsettled: 0 },
  tests: null,
  change: null,
  timeToFix: null,
  assets: null,
  attention: [],
  couldNotCheck: [],
  ...over,
});
const targets = [
  { id: "t1", owner: "a", target_url: "https://a.test" },
  { id: "t2", owner: "a", target_url: "https://b.test" },
  { id: "t3", owner: "b", target_url: "https://c.test" },
];

describe("pulseDay", () => {
  it("keeps the counts, and leaves out a part that couldn't be read", () => {
    expect(pulseDay(pulse())).toEqual({
      sites_monitored: 3, sites_checked: 2,
      findings_open: 12, findings_critical: 1, findings_high: 2, findings_known_exploited: 0, findings_overdue: 3, findings_complete: true,
      certs_expired: 0, certs_expiring: 1,
      threats_exposed: 2,
    });
    expect(pulseDay(pulse({ findings: null, certificates: null, threats: null, couldNotCheck: ["findings"] }))).toEqual({ sites_monitored: 3, sites_checked: 2 });
    expect(pulseDay(pulse({ findings: { ...pulse().findings!, open: 4, complete: false } }))).not.toHaveProperty("findings_open");
  });
});

describe("recordPulseDays", () => {
  it("writes one row an account a day, however often it runs", async () => {
    const d = memoryDb({ monitored_targets: targets, pulse_days: [] });
    const load = vi.fn(async () => pulse());
    expect(await recordPulseDays(d.client, { now: NOW, load })).toEqual({ accounts: 2, recorded: 2, partial: 0, errors: [] });
    await recordPulseDays(d.client, { now: new Date("2026-12-26T20:00:00Z"), load });
    expect(d.rows("pulse_days").map((r) => [r.owner, r.day, r.findings_open])).toEqual([["a", "2026-12-26", 12], ["b", "2026-12-26", 12]]);
    await recordPulseDays(d.client, { now: new Date("2026-12-27T08:00:00Z"), load });
    expect(d.rows("pulse_days")).toHaveLength(4);
  });

  it("a second run fills in what the first couldn't read, and never blanks what it could", async () => {
    const d = memoryDb({ monitored_targets: [targets[0]], pulse_days: [] });
    const blind = pulse({ findings: null, couldNotCheck: ["findings"] });
    expect(await recordPulseDays(d.client, { now: NOW, load: async () => blind })).toMatchObject({ recorded: 1, partial: 1 });
    expect(d.rows("pulse_days")[0].findings_open ?? null).toBeNull();
    await recordPulseDays(d.client, { now: NOW, load: async () => pulse() });
    expect(d.rows("pulse_days")[0].findings_open).toBe(12);
    await recordPulseDays(d.client, { now: NOW, load: async () => blind });
    expect(d.rows("pulse_days")[0].findings_open).toBe(12);
  });

  it("one account failing doesn't stop the others, and is reported", async () => {
    const d = memoryDb({ monitored_targets: targets, pulse_days: [] });
    const load = vi.fn(async (_: unknown, owner: string) => {
      if (owner === "a") throw new Error("boom");
      return pulse();
    });
    expect(await recordPulseDays(d.client, { now: NOW, load })).toMatchObject({ accounts: 2, recorded: 1, errors: ["boom"] });
  });

  it("reports a row that wasn't saved, and stops when the accounts can't be read", async () => {
    const d = memoryDb({ monitored_targets: [targets[0]], pulse_days: [] });
    d.fail({ table: "pulse_days", op: "upsert", message: "no space" });
    expect(await recordPulseDays(d.client, { now: NOW, load: async () => pulse() })).toMatchObject({ recorded: 0, errors: ["no space"] });
    const e = memoryDb({});
    e.fail({ table: "monitored_targets", op: "select", message: "down" });
    await expect(recordPulseDays(e.client, { now: NOW, load: async () => pulse() })).rejects.toThrow(/down/);
  });
});

describe("loadPulseTrend", () => {
  const day = (d: string, over: Record<string, unknown> = {}) => ({ owner: "a", day: d, findings_open: 20, findings_critical: 3, findings_complete: true, ...over });

  it("compares with the oldest whole count from the last 30 days", async () => {
    const d = memoryDb({ pulse_days: [day("2026-11-01"), day("2026-11-27", { findings_complete: false }), day("2026-11-28", { findings_open: null }), day("2026-11-29", { findings_open: 18 }), day("2026-12-10"), { ...day("2026-11-27"), owner: "b" }] });
    expect(await loadPulseTrend(d.client, "a", NOW)).toEqual({ since: "2026-11-29", open: 18, critical: 3 });
  });

  it("says nothing until there is a week to compare", async () => {
    expect(await loadPulseTrend(memoryDb({ pulse_days: [day("2026-12-22")] }).client, "a", NOW)).toBeNull();
    expect(await loadPulseTrend(memoryDb({ pulse_days: [day("2026-12-19")] }).client, "a", NOW)).toMatchObject({ since: "2026-12-19" });
  });

  it("a failed read is an error, unless the table isn't there yet", async () => {
    const d = memoryDb({ pulse_days: [] });
    d.fail({ table: "pulse_days", op: "select", message: "down", once: true });
    await expect(loadPulseTrend(d.client, "a", NOW)).rejects.toThrow(/down/);
    d.fail({ table: "pulse_days", op: "select", message: "missing", code: "42P01" });
    expect(await loadPulseTrend(d.client, "a", NOW)).toBeNull();
  });
});
