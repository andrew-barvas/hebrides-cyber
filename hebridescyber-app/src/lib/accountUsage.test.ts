import { beforeEach, describe, expect, it, vi } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import { loadAccountUsage, monthName, recordUsage, scanTime, usageMonths } from "./accountUsage";

const NOW = new Date("2027-01-10T12:00:00Z");
const row = (over = {}) => ({ scans: 4, scan_seconds: 600, api_calls: 7, ai_calls: 2, counted_from: "2026-12-28T09:00:00Z", ...over });

/** Answers each read; `broken` fails the named one. */
function db(opts: { broken?: string; rows?: Record<string, unknown> } = {}) {
  const asked: unknown[] = [];
  const err = (name: string) => (opts.broken === name ? { message: "down" } : null);
  const from = (table: string) => {
    const b = {
      select: () => b,
      eq: (c: string, v: unknown) => (asked.push([table, c, v]), b),
      is: (c: string, v: unknown) => (asked.push([table, c, v]), b),
      then: (ok: (v: unknown) => unknown) => Promise.resolve({ count: err(table) ? null : 2, error: err(table) }).then(ok),
    };
    return b;
  };
  const rpc = async (fn: string, args: { p_month?: string }) => {
    asked.push([fn, args]);
    if (fn === "monitored_targets_cap") return { data: err(fn) ? null : 3, error: err(fn) };
    return { data: err(fn) ? null : [(opts.rows ?? {})[args.p_month!] ?? row()], error: err(fn) };
  };
  return { sb: { from, rpc } as unknown as SupabaseClient, asked };
}

beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => {});
});

describe("usageMonths", () => {
  it.each([
    ["2027-01-01T00:00:00Z", ["2027-01-01", "2026-12-01"]],
    ["2026-12-31T23:59:59Z", ["2026-12-01", "2026-11-01"]],
    ["2027-03-31T12:00:00Z", ["2027-03-01", "2027-02-01"]],
  ])("at %s", (now, months) => {
    expect(usageMonths(new Date(now))).toEqual(months);
  });
});

describe("loadAccountUsage", () => {
  it("reads this month and last for the one account", async () => {
    const { sb, asked } = db({ rows: { "2026-12-01": row({ scans: 9, api_calls: 0 }) } });
    expect(await loadAccountUsage(sb, "u1", NOW)).toEqual({
      sites: { count: 2, allowed: 3 },
      devices: 2,
      months: [
        { month: "2027-01", scans: 4, scanSeconds: 600, apiCalls: 7, aiCalls: 2 },
        { month: "2026-12", scans: 9, scanSeconds: 600, apiCalls: 0, aiCalls: 2 },
      ],
      callsCountedFrom: "2026-12-28T09:00:00Z",
    });
    expect(asked).toEqual(expect.arrayContaining([
      ["monitored_targets", "owner", "u1"],
      ["monitored_targets", "paused_at", null],
      ["agent_devices", "owner", "u1"],
      ["agent_devices", "revoked_at", null],
      ["monitored_targets_cap", { p_owner: "u1" }],
      ["account_usage", { p_owner: "u1", p_month: "2027-01-01" }],
      ["account_usage", { p_owner: "u1", p_month: "2026-12-01" }],
    ]));
    expect(asked).toHaveLength(7);
  });

  it("drops the starting date once both months were counted in full, and keeps null apart from zero", async () => {
    const from = "2026-11-02T00:00:00Z";
    expect((await loadAccountUsage(db({ rows: { "2027-01-01": row({ counted_from: from }) } }).sb, "u1", NOW)).callsCountedFrom).toBeNull();
    const never = row({ api_calls: null, ai_calls: null, counted_from: null });
    const usage = await loadAccountUsage(db({ rows: { "2027-01-01": never, "2026-12-01": never } }).sb, "u1", NOW);
    expect(usage.months.map((m) => m.apiCalls)).toEqual([null, null]);
    expect(usage.callsCountedFrom).toBeNull();
  });

  it.each(["monitored_targets", "monitored_targets_cap", "agent_devices", "account_usage"])("throws when %s can't be read, rather than showing a zero", async (broken) => {
    await expect(loadAccountUsage(db({ broken }).sb, "u1", NOW)).rejects.toThrow("Could not read usage");
  });
});

describe("recordUsage", () => {
  it("never throws", async () => {
    const rpc = vi.fn().mockResolvedValueOnce({ error: null }).mockResolvedValueOnce({ error: { message: "down" } }).mockRejectedValueOnce(new Error("gone"));
    for (let i = 0; i < 3; i++) await expect(recordUsage({ rpc } as unknown as SupabaseClient, "u1", "ai_call")).resolves.toBeUndefined();
    await expect(recordUsage({} as SupabaseClient, "u1", "ai_call")).resolves.toBeUndefined();
    expect(rpc).toHaveBeenCalledWith("count_usage", { p_owner: "u1", p_kind: "ai_call" });
  });
});

describe("words", () => {
  it.each([[0, "0 min"], [20, "Under 1 min"], [90, "2 min"], [3599, "1 h 0 min"], [12_000, "3 h 20 min"]])("%i seconds is %s", (s, text) => {
    expect(scanTime(s)).toBe(text);
  });
  it("names a month", () => {
    expect(monthName("2026-12")).toBe("December 2026");
  });
});
