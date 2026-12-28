import { describe, expect, it } from "vitest";
import { dueAt, durationText, exposureTimeline, fixState, episodeStart, threatMetrics, tightenedDueAt, timeToAlertMs, type TimelineEvent, type TimelineRow } from "./timeline";

const day = (n: number, h = 0) => new Date(Date.UTC(2026, 10, 1 + n, h)).toISOString();
const at = (n: number) => new Date(day(n));
const DAY = 86_400_000;
const POLICY = { critical: 15, high: 30, medium: 90 };

const row = (over: Partial<TimelineRow> = {}): TimelineRow => ({ status: "open", first_seen_at: day(0), first_alerted_at: day(0, 2), patched_at: null, verified_at: null, ...over });
const ev = (kind: string, n: number, from: string | null = null): TimelineEvent => ({ kind, at: day(n), from_value: from });

describe("exposureTimeline", () => {
  it("runs from the alert to the confirmed fix", () => {
    const t = exposureTimeline(row({ status: "verified_fixed", patched_at: day(3), verified_at: day(5) }), [ev("opened", 0), ev("verified", 5)], at(20));
    expect(t).toMatchObject({ openedAt: day(0), alertedAt: day(0, 2), patchedAt: day(3), verifiedAt: day(5), state: "fixed", within14: "yes" });
    expect(t.timeToFixMs).toBe(5 * DAY - 2 * 3_600_000);
  });

  it("a confirmed fix counts from the patched date, which the check proved", () => {
    const late = row({ status: "verified_fixed", patched_at: day(10), verified_at: day(20) });
    expect(exposureTimeline(late, [ev("opened", 0), ev("verified", 20)], at(21)).within14).toBe("yes");
    expect(exposureTimeline({ ...late, patched_at: null }, [ev("opened", 0), ev("verified", 20)], at(21)).within14).toBe("no");
    // A patch dated before we found the problem can't be what fixed it.
    expect(exposureTimeline({ ...late, patched_at: day(-3) }, [ev("opened", 0), ev("verified", 20)], at(21)).within14).toBe("no");
  });

  it("patched but not confirmed is never a yes", () => {
    const t = exposureTimeline(row({ status: "patched_unverified", patched_at: day(1) }), [ev("opened", 0)], at(2));
    expect(t).toMatchObject({ state: "patched", within14: "unconfirmed", verifiedAt: null, timeToFixMs: null });
    expect(exposureTimeline(row({ status: "patched_unverified", patched_at: day(15) }), [ev("opened", 0)], at(16)).within14).toBe("no");
  });

  it("an accepted risk keeps the clock running, and is never a yes", () => {
    expect(exposureTimeline(row({ status: "risk_accepted" }), [ev("opened", 0)], at(5))).toMatchObject({ state: "accepted", within14: "pending" });
    expect(exposureTimeline(row({ status: "risk_accepted" }), [ev("opened", 0)], at(15)).within14).toBe("no");
  });

  it("no longer seen isn't fixed", () => {
    expect(exposureTimeline(row({ status: "no_longer_seen" }), [ev("opened", 0), ev("closed", 2)], at(5))).toMatchObject({ state: "gone", within14: "unconfirmed", timeToFixMs: null });
  });

  it("an exposure that came back starts again: the first fix isn't counted", () => {
    const events = [ev("opened", 0), ev("verified", 5), ev("reopened", 40)];
    const open = exposureTimeline(row({ status: "open", verified_at: day(5) }), events, at(41));
    expect(open).toMatchObject({ openedAt: day(40), verifiedAt: null, alertedAt: null, firstAlertedAt: day(0, 2), within14: "pending", timeToFixMs: null });
    const fixed = exposureTimeline(row({ status: "verified_fixed", verified_at: day(43) }), [...events, ev("verified", 43)], at(44));
    expect(fixed).toMatchObject({ verifiedAt: day(43), within14: "yes", timeToFixMs: 3 * DAY });
  });

  it("one that only dropped out of sight keeps its clock", () => {
    const blip = [ev("opened", 0), ev("closed", 10), ev("reopened", 12, "no_longer_seen")];
    expect(episodeStart(blip)).toBe(day(0));
    // Found on day 0, fixed on day 20: 20 days, not 8.
    expect(exposureTimeline(row({ status: "verified_fixed", verified_at: day(20) }), [...blip, ev("verified", 20)], at(21))).toMatchObject({ openedAt: day(0), within14: "no" });
    // Gone for longer than the window, or back after a confirmed fix: a new start.
    expect(episodeStart([ev("opened", 0), ev("closed", 10), ev("reopened", 50, "no_longer_seen")])).toBe(day(50));
    expect(episodeStart([ev("opened", 0), ev("verified", 5), ev("reopened", 6, "verified_fixed")])).toBe(day(6));
    // Two blips after a fix go back to where that episode started.
    expect(episodeStart([ev("reopened", 12, "no_longer_seen"), ev("closed", 11), ev("reopened", 6, "verified_fixed"), ev("opened", 0)])).toBe(day(6));
    expect(episodeStart([])).toBeNull();
  });

  it("without alerts there's no time to fix, and without events it falls back to the row", () => {
    const t = exposureTimeline(row({ status: "verified_fixed", first_alerted_at: null, verified_at: day(4) }), [], at(5));
    expect(t).toMatchObject({ openedAt: day(0), verifiedAt: day(4), timeToFixMs: null, within14: "yes" });
  });

  it("maps every status to a state, and only a confirmed one to fixed", () => {
    expect([null, "open", "in_progress", "risk_requested"].map((s) => fixState(s as never))).toEqual(["open", "open", "open", "open"]);
    expect(fixState("verified_fixed")).toBe("fixed");
  });
});

describe("metrics", () => {
  it("time to alert counts from KEV, else from publication, and is never negative", () => {
    const dates = { disclosedAt: day(-9), kevDateAdded: day(-2), publishedAt: day(-1) };
    expect(timeToAlertMs(dates, day(0))).toBe(2 * DAY);
    expect(timeToAlertMs({ ...dates, kevDateAdded: null }, day(0))).toBe(DAY);
    expect(timeToAlertMs(dates, day(-3))).toBe(0);
    expect(timeToAlertMs(dates, null)).toBeNull();
    expect(timeToAlertMs({ disclosedAt: null, kevDateAdded: null, publishedAt: null }, day(0))).toBeNull();
  });

  it("counts each state once, and takes the middle time to fix", () => {
    const now = at(30);
    const fixed = (n: number) => exposureTimeline(row({ status: "verified_fixed", first_alerted_at: day(0), verified_at: day(n) }), [ev("opened", 0), ev("verified", n)], now);
    const m = threatMetrics({ disclosedAt: null, kevDateAdded: day(-1), publishedAt: null }, [
      fixed(2),
      fixed(4),
      fixed(20),
      exposureTimeline(row({ status: "patched_unverified", patched_at: day(1) }), [], now),
      exposureTimeline(row({ status: "risk_accepted" }), [], now),
      exposureTimeline(row({ status: "no_longer_seen" }), [], now),
      exposureTimeline(row(), [], now),
    ]);
    expect(m).toMatchObject({ total: 7, fixed: 3, patchedUnconfirmed: 1, accepted: 1, gone: 1, open: 1, within14: 2, late: 3, medianTimeToFixMs: 4 * DAY, timeToAlertMs: DAY });
    expect(threatMetrics({ disclosedAt: null, kevDateAdded: null, publishedAt: null }, [fixed(2), fixed(4)]).medianTimeToFixMs).toBe(3 * DAY);
    expect(threatMetrics({ disclosedAt: null, kevDateAdded: null, publishedAt: null }, [])).toMatchObject({ total: 0, medianTimeToFixMs: null, firstAlertedAt: null });
  });

  it("writes durations in plain units", () => {
    expect([10_000, 90 * 60_000, 25 * 3_600_000, 3 * DAY].map(durationText)).toEqual(["1 minute", "1 hour", "25 hours", "3 days"]);
  });
});

describe("deadlines", () => {
  it("KEV and critical threats get 14 days, others the account's own", () => {
    expect(dueAt({ severity: "high", kevDateAdded: "2026-10-01" }, day(0), POLICY)).toBe(day(14));
    expect(dueAt({ severity: "critical", kevDateAdded: null }, day(0), { ...POLICY, critical: 60 })).toBe(day(14));
    expect(dueAt({ severity: "high", kevDateAdded: null }, day(0), POLICY)).toBe(day(30));
    // A shorter limit for the most important assets only ever brings it forward.
    expect(dueAt({ severity: "high", kevDateAdded: "2026-10-01" }, day(0), { ...POLICY, atMost: 3 })).toBe(day(3));
    expect(dueAt({ severity: "high", kevDateAdded: null }, day(0), { ...POLICY, high: 2, atMost: 5 })).toBe(day(2));
  });

  it("a KEV listing after the exposure opened brings the deadline forward, once", () => {
    expect(tightenedDueAt(day(5), day(30), day(0))).toBe(day(19));
    expect(tightenedDueAt(day(5), day(19), day(0))).toBeNull();
    // Already on KEV when it opened but we only learned later: 14 days from opening.
    expect(tightenedDueAt(day(-5), day(30), day(0))).toBe(day(14));
    // Already that soon, or listed too late to matter: the deadline stands.
    expect(tightenedDueAt(day(-5), day(14), day(0))).toBeNull();
    expect(tightenedDueAt(day(20), day(30), day(0))).toBeNull();
    expect(tightenedDueAt(null, day(30), day(0))).toBeNull();
    expect(tightenedDueAt(day(5), null, day(0))).toBeNull();
  });
});
