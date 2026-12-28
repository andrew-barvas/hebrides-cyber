import { describe, expect, it, vi } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import { engagementTotals, loadEngagementTotals } from "./engagementTotals";

const NOW = new Date("2026-12-24T12:00:00Z");
type Row = Parameters<typeof engagementTotals>[0][number];
const row = (state: Row["state"], over: Partial<Row> = {}): Row => ({ id: "e", state, window_start: "2026-12-20T00:00:00Z", window_end: "2027-01-20T00:00:00Z", expires_at: null, ...over });

describe("engagementTotals", () => {
  it("counts each engagement by what it needs next", () => {
    expect(
      engagementTotals(
        [
          row("booked"),
          row("scoped"),
          row("authorised"),
          row("in_window", { window_end: "2026-12-28T00:00:00Z" }),
          row("authorised", { window_start: "2027-01-01T00:00:00Z" }),
          row("in_window", { window_end: "2026-12-23T00:00:00Z" }),
          row("in_window", { expires_at: "2026-12-24T00:00:00Z" }),
          row("reported"),
          row("closed"),
          row("aborted"),
        ],
        NOW
      )
    ).toEqual({ settingUp: 2, testing: 2, endingSoon: 1, overdue: 2, reporting: 1 });
  });
});

describe("loadEngagementTotals", () => {
  it("is unknown, not zero, when the read fails", async () => {
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    const q: Record<string, unknown> = {};
    for (const m of ["select", "not", "order", "gt", "limit"]) q[m] = () => q;
    q.then = (ok: (r: unknown) => unknown) => Promise.resolve({ data: null, error: { message: "down" } }).then(ok);
    expect(await loadEngagementTotals({ from: () => q } as unknown as SupabaseClient, NOW)).toBeNull();
  });
});
