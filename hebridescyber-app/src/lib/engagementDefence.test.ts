import { describe, expect, it } from "vitest";
import { COVERAGE_AREAS } from "./engagementCoverage";
import { defenceAdvice, describeMinutes, summariseDefence, type ActivityForScore } from "./engagementDefence";

const at = (minutes: number) => new Date(Date.UTC(2026, 11, 1, 9, minutes)).toISOString();
const entry = (response: ActivityForScore["response"], area: string | null = null, noticedAfter?: number): ActivityForScore => ({ area, started_at: at(0), response, noticed_at: noticedAfter === undefined ? null : at(noticedAfter) });

describe("summariseDefence", () => {
  it("scores only what was answered with certainty", () => {
    const s = summariseDefence([entry("blocked"), entry("alerted"), entry("logged"), entry("not_noticed"), entry("unsure"), entry(null)]);
    expect(s).toMatchObject({ shared: 6, answered: 5, scored: 4, noticed: 2, logged: 1, missed: 1, unsure: 1, noticedPercent: 50 });
  });

  it("gives no percentage when there is nothing to score", () => {
    expect(summariseDefence([]).noticedPercent).toBeNull();
    expect(summariseDefence([entry("unsure"), entry(null)]).noticedPercent).toBeNull();
  });

  it("takes the median time to notice, ignoring times on anything not noticed", () => {
    expect(summariseDefence([entry("alerted", null, 10), entry("blocked", null, 0), entry("alerted", null, 50)]).medianMinutesToNotice).toBe(10);
    expect(summariseDefence([entry("alerted", null, 10), entry("alerted", null, 20)]).medianMinutesToNotice).toBe(15);
    expect(summariseDefence([entry("logged", null, 5), entry("alerted")]).medianMinutesToNotice).toBeNull();
  });

  it("lists where things went by unseen, most first, with what to do", () => {
    const { gaps } = summariseDefence([entry("not_noticed", "ATHN"), entry("logged", "ATHN"), entry("not_noticed", "INPV"), entry("not_noticed", "ZZZZ"), entry("blocked", "CRYP")]);
    expect(gaps.map((g) => [g.name, g.count])).toEqual([["Sign-in", 2], ["General", 1], ["Input handling", 1]]);
    expect(gaps[0].advice).toMatch(/failed sign-ins/i);
  });
});

describe("defenceAdvice", () => {
  it("has its own advice for every area, and general advice otherwise", () => {
    const advice = COVERAGE_AREAS.map((a) => defenceAdvice(a.id));
    expect(new Set([...advice, defenceAdvice(null)]).size).toBe(COVERAGE_AREAS.length + 1);
    expect(defenceAdvice("ZZZZ")).toBe(defenceAdvice(null));
  });
});

describe("describeMinutes", () => {
  it.each([
    [0, "under a minute"],
    [1, "1 minute"],
    [45, "45 minutes"],
    [180, "3 hours"],
    [2880, "2 days"],
  ])("%s minutes is %s", (n, text) => {
    expect(describeMinutes(n)).toBe(text);
  });
});
