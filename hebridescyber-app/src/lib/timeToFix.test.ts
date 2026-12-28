import { describe, expect, it } from "vitest";
import { timeToFix, type FixedRow } from "./timeToFix";

const row = (severity: string, days: number, over: Partial<FixedRow> = {}): FixedRow => ({
  target_host: "shop.example",
  check_id: `c${days}`,
  severity,
  first_seen_at: "2026-12-01T00:00:00Z",
  resolved_at: new Date(Date.parse("2026-12-01T00:00:00Z") + days * 86_400_000).toISOString(),
  ...over,
});

describe("timeToFix", () => {
  it("gives the middle number of days and how many cases it rests on, by severity", () => {
    // Worked by hand: critical 1, 2, 9 → 2; high 4, 8 → 6; all five 1, 2, 4, 8, 9 → 4.
    const rows = [row("critical", 9), row("critical", 1), row("critical", 2), row("high", 8), row("high", 4)];
    expect(timeToFix(rows, () => false)).toEqual({
      cases: 5,
      medianDays: 4,
      bySeverity: { critical: { cases: 3, medianDays: 2 }, high: { cases: 2, medianDays: 6 }, medium: { cases: 0, medianDays: null }, low: { cases: 0, medianDays: null } },
    });
  });

  it("leaves out false positives, info findings and dates that make no sense", () => {
    const rows = [row("critical", 3), row("critical", 50, { check_id: "wrong" }), row("info", 1), row("high", -2), row("low", 1, { first_seen_at: "nonsense" })];
    expect(timeToFix(rows, (r) => r.check_id === "wrong")).toMatchObject({ cases: 1, medianDays: 3 });
  });

  it("has no answer, not zero, when nothing was fixed", () => {
    expect(timeToFix([], () => false)).toMatchObject({ cases: 0, medianDays: null });
  });
});
