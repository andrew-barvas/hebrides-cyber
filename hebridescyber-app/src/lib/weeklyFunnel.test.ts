import type { SupabaseClient } from "@supabase/supabase-js";
import { describe, expect, it, vi } from "vitest";
import { countFreeCheck, funnelEmail, loadWeeklyFunnel, weekStart } from "./weeklyFunnel";

const row = { free_checks: 40, sign_ups: 6, first_proofs: 3, first_payments: 1 };
const client = (rpc: unknown) => ({ rpc }) as unknown as SupabaseClient;

describe("weekStart", () => {
  it.each([
    ["2026-12-28T07:11:00Z", "2026-12-28"], // a Monday
    ["2026-12-27T23:59:59Z", "2026-12-21"], // the Sunday before it
    ["2027-01-01T00:00:00Z", "2026-12-28"], // across the year
  ])("%s is in the week of %s", (now, monday) => expect(weekStart(new Date(now)).toISOString()).toBe(`${monday}T00:00:00.000Z`));
});

describe("loadWeeklyFunnel", () => {
  it("counts the last finished week and the one before, never the week under way", async () => {
    const rpc = vi.fn(async (_fn: string, args: { p_from: string }) => ({ data: [{ ...row, free_checks: args.p_from.startsWith("2026-12-21") ? 40 : null }], error: null }));
    expect(await loadWeeklyFunnel(client(rpc), new Date("2026-12-28T07:11:00Z"))).toEqual([
      { from: "2026-12-21", freeChecks: 40, signUps: 6, firstProofs: 3, firstPayments: 1 },
      { from: "2026-12-14", freeChecks: null, signUps: 6, firstProofs: 3, firstPayments: 1 },
    ]);
    expect(rpc.mock.calls.map((c) => c[1])).toEqual([
      { p_from: "2026-12-21T00:00:00.000Z", p_to: "2026-12-28T00:00:00.000Z" },
      { p_from: "2026-12-14T00:00:00.000Z", p_to: "2026-12-21T00:00:00.000Z" },
    ]);
  });

  it.each([{ data: null, error: { message: "down" } }, { data: [], error: null }])("throws rather than reporting noughts when the count fails", async (answer) => {
    await expect(loadWeeklyFunnel(client(async () => answer))).rejects.toThrow(/Could not count/);
  });
});

describe("funnelEmail", () => {
  const week = (from: string, over = {}) => ({ from, freeChecks: 1200, signUps: 1, firstProofs: 0, firstPayments: 0, ...over });

  it("gives the four totals beside the week before", () => {
    const mail = funnelEmail([week("2026-12-21"), week("2026-12-14", { freeChecks: null })], "https://x.test/admin");
    expect(mail.subject).toBe("Week of 21 December: 1 sign-up, 0 started paying");
    for (const text of ["Free checks", "1,200", "Not counted", "Sign-ups", "Proved a first site", "Started paying", "https://x.test/admin"]) expect(mail.html).toContain(text);
  });
});

describe("countFreeCheck", () => {
  it("sends nothing about the check, and never throws", async () => {
    const error = vi.spyOn(console, "error").mockImplementation(() => {});
    const rpc = vi.fn().mockResolvedValueOnce({ error: null }).mockResolvedValueOnce({ error: { message: "missing" } }).mockRejectedValueOnce(new Error("down"));
    for (let i = 0; i < 3; i++) await countFreeCheck(client(rpc));
    expect(rpc.mock.calls).toEqual([["count_free_check"], ["count_free_check"], ["count_free_check"]]);
    expect(error).toHaveBeenCalledTimes(2);
  });
});
