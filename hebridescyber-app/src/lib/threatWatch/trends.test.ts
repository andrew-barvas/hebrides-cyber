import { describe, expect, it } from "vitest";
import { memoryDb } from "./testDb";
import { balanceText, fixTimeText, loadTrendEvents, monthlyTrends, type TrendEvent } from "./trends";

const NOW = new Date("2026-12-17T12:00:00.000Z");
const ev = (exposure_id: string, at: string, kind: string, to_value: string | null = null): TrendEvent => ({ exposure_id, at, kind, to_value });
const DAY = 86_400_000;

describe("monthlyTrends", () => {
  const events: TrendEvent[] = [
    // e1: found in October, fixed in November after 10 days, on time.
    ev("e1", "2026-10-25T00:00:00Z", "first_assessed", "exposed"),
    ev("e1", "2026-10-25T00:00:00Z", "opened", "open"),
    ev("e1", "2026-11-04T00:00:00Z", "verdict_changed", "not_seen"),
    ev("e1", "2026-11-04T00:00:00Z", "verified", "verified_fixed"),
    // e2: found in October, missed its deadline, fixed in November after 30 days.
    ev("e2", "2026-10-20T00:00:00Z", "first_assessed", "exposed"),
    ev("e2", "2026-10-20T00:00:00Z", "opened", "open"),
    ev("e2", "2026-11-10T00:00:00Z", "deadline_missed"),
    ev("e2", "2026-11-19T00:00:00Z", "verified", "verified_fixed"),
    // e3: open and Exposed since November, risk accepted in December (still open, not fixed).
    ev("e3", "2026-11-15T00:00:00Z", "first_assessed", "exposed"),
    ev("e3", "2026-11-15T00:00:00Z", "opened", "open"),
    ev("e3", "2026-12-05T00:00:00Z", "risk_accepted", "risk_accepted"),
    // e4: possibly exposed: open but never counted as Exposed.
    ev("e4", "2026-11-01T00:00:00Z", "first_assessed", "possibly_exposed"),
    ev("e4", "2026-11-01T00:00:00Z", "opened", "open"),
    // e5: marked not affected in December: no longer counted.
    ev("e5", "2026-11-02T00:00:00Z", "first_assessed", "exposed"),
    ev("e5", "2026-11-02T00:00:00Z", "opened", "open"),
    ev("e5", "2026-12-02T00:00:00Z", "not_affected_approved", "not_affected"),
  ];
  const t = monthlyTrends(events, NOW, 3);

  it("covers the last months, the current one so far", () => {
    expect(t.map((m) => [m.month, m.partial])).toEqual([["2026-10", false], ["2026-11", false], ["2026-12", true]]);
  });

  it("counts only confirmed fixes, and which were on time", () => {
    expect(t[1]).toMatchObject({ fixed: 2, fixedInTime: 1, percentInTime: 50, medianTimeToFixMs: 20 * DAY });
    expect(t[0]).toMatchObject({ fixed: 0, percentInTime: null, medianTimeToFixMs: null });
    expect(t[2].fixed).toBe(0);
  });

  it("counts what was open and Exposed at each month's end", () => {
    // October: e1, e2. November: e3, e5 (e1 and e2 fixed). December: e3 (accepted is still open work; e5 is not affected).
    expect(t.map((m) => m.openExposedAtEnd)).toEqual([2, 2, 1]);
  });

  it("counts what opened each month, and what was settled without a fix", () => {
    // October: e1, e2. November: e3, e4, e5. An accepted risk (e3) isn't settled; "not affected" (e5) is.
    expect(t.map((m) => [m.opened, m.settledOther])).toEqual([[2, 0], [3, 0], [0, 1]]);
  });

  it("counts one that comes back again, and one no longer seen once", () => {
    const [nov, dec] = monthlyTrends(
      [
        ev("e6", "2026-11-01T00:00:00Z", "opened", "open"),
        ev("e6", "2026-11-05T00:00:00Z", "closed", "no_longer_seen"),
        ev("e6", "2026-11-06T00:00:00Z", "status_changed", "no_longer_seen"),
        ev("e6", "2026-12-01T00:00:00Z", "reopened", "open"),
        ev("e6", "2026-12-03T00:00:00Z", "verified", "verified_fixed"),
      ],
      NOW,
      2
    );
    expect(nov).toMatchObject({ opened: 1, fixed: 0, settledOther: 1 });
    expect(dec).toMatchObject({ opened: 1, fixed: 1, settledOther: 0 });
  });

  it("is all zeros with no history, and ignores events it can't date", () => {
    expect(monthlyTrends([ev("x", "not a date", "verified", "verified_fixed")], NOW, 2).every((m) => m.fixed === 0 && m.openExposedAtEnd === 0)).toBe(true);
  });

  it("a fix whose opening is older than the history still counts, without a time", () => {
    const m = monthlyTrends([ev("e9", "2026-12-03T00:00:00Z", "verified", "verified_fixed")], NOW, 1)[0];
    expect(m).toMatchObject({ fixed: 1, fixedInTime: 1, medianTimeToFixMs: null });
  });
});

describe("balanceText", () => {
  const month = (opened: number, fixed: number, settledOther: number) => ({ opened, fixed, settledOther });

  it("says whether more opened than were settled", () => {
    expect(balanceText(month(5, 2, 1))).toBe("5 opened and 3 were settled: 2 more to deal with.");
    expect(balanceText(month(1, 3, 1))).toBe("1 opened and 4 were settled: 3 fewer to deal with.");
    expect(balanceText(month(1, 1, 0))).toBe("1 opened and 1 was settled: no change.");
    expect(balanceText(month(0, 0, 0))).toBe("None opened and none were settled.");
  });
});

describe("fixTimeText", () => {
  it("says hours, then days", () => {
    expect(fixTimeText(null)).toBe("none confirmed");
    expect(fixTimeText(5 * 3_600_000)).toBe("5 hours");
    expect(fixTimeText(DAY)).toBe("1 day");
    expect(fixTimeText(3.5 * DAY)).toBe("3.5 days");
  });
});

describe("loadTrendEvents", () => {
  it("reads one account's history, or null when it can't", async () => {
    const db = memoryDb({
      threat_exposure_events: [
        { id: 1, exposure_id: "e1", owner: "o1", at: "2026-12-01T00:00:00Z", kind: "opened", to_value: "open" },
        { id: 2, exposure_id: "e2", owner: "o2", at: "2026-12-01T00:00:00Z", kind: "opened", to_value: "open" },
        { id: 3, exposure_id: "e1", owner: "o1", at: "2026-12-02T00:00:00Z", kind: "assigned", to_value: "u1" },
      ],
    });
    expect((await loadTrendEvents(db.client, "o1", null))!.map((e) => e.exposure_id)).toEqual(["e1"]);
    expect(await loadTrendEvents(db.client, "o1", ["e2"])).toEqual([]);
    db.fail({ table: "threat_exposure_events", op: "select", message: "boom", once: true });
    expect(await loadTrendEvents(db.client, "o1", null)).toBeNull();
  });
});
