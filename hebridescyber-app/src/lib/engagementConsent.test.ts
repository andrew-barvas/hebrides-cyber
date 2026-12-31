// @vitest-environment node
import { describe, expect, it } from "vitest";
import { consentCovers, consentTerms, consentWording, MAX_WORDING, type ConsentTerms } from "./engagementConsent";

const engagement = { reference: "ENG-1", window_start: "2026-11-01T00:00:00+00:00", window_end: "2026-11-30T00:00:00+00:00" };
const slot = (day: number, from: number, to: number) => ({ starts_at: new Date(Date.UTC(2026, 10, day, from)).toISOString(), ends_at: new Date(Date.UTC(2026, 10, day, to)).toISOString() });
const terms = (o: { engagement?: object; slots?: ReturnType<typeof slot>[]; excluded?: string[] } = {}) => consentTerms({ ...engagement, ...o.engagement }, o.slots ?? [], o.excluded ?? []) as ConsentTerms;

describe("consentTerms", () => {
  it("reads the same whatever order or time format it is given", () => {
    expect(terms({ slots: [slot(3, 9, 17), slot(2, 9, 17)], excluded: ["b.test", "a.test"] })).toEqual({
      windowStart: "2026-11-01T00:00:00.000Z",
      windowEnd: "2026-11-30T00:00:00.000Z",
      testingTimes: [2, 3].map((d) => ({ startsAt: `2026-11-0${d}T09:00:00.000Z`, endsAt: `2026-11-0${d}T17:00:00.000Z` })),
      excludedHosts: ["a.test", "b.test"],
    });
  });

  it("is nothing without a usable window: there is nothing to agree to yet", () => {
    for (const over of [{ window_start: null }, { window_end: null }, { window_end: "soon" }, { window_end: engagement.window_start }]) expect(consentTerms({ ...engagement, ...over }, [], [])).toBeNull();
  });
});

describe("consentWording", () => {
  it("names the system, engagement, window, testing times and exclusions", () => {
    const text = consentWording("shop.test", "ENG-1", terms({ slots: [slot(2, 9, 17)], excluded: ["old.test"] }));
    for (const part of ["shop.test", "ENG-1", "2026-11-01 00:00 to 2026-11-30 00:00 UTC", "2026-11-02 09:00 to 2026-11-02 17:00", "old.test", "I can withdraw this"]) expect(text).toContain(part);
    expect(consentWording("shop.test", "ENG-1", terms())).toContain("at any time in that window");
  });

  it("changes whenever the terms do, even when there are too many to list", () => {
    const many = Array.from({ length: 200 }, (_, i) => `system-${i}.example.test`);
    const text = consentWording("shop.test", "ENG-1", terms({ excluded: many }));
    expect(text.length).toBeLessThanOrEqual(MAX_WORDING);
    expect(text).toContain("200 systems listed as out of scope on this page");
    expect(consentWording("shop.test", "ENG-1", terms({ excluded: [...many.slice(1), "other.test"] }))).not.toBe(text);
  });
});

describe("a speed limit in the terms", () => {
  const fast = (n: number | null) => consentTerms({ ...engagement, max_requests_per_second: n }, [], []) as ConsentTerms;

  it("is in the wording the customer signs", () => {
    expect(consentWording("shop.test", "ENG-1", fast(5))).toContain("at no more than 5 requests a second to each system.");
    expect(consentWording("shop.test", "ENG-1", fast(1))).toContain("at no more than 1 request a second to each system.");
    expect(consentWording("shop.test", "ENG-1", fast(5)).split("Terms reference")[1]).not.toBe(consentWording("shop.test", "ENG-1", fast(6)).split("Terms reference")[1]);
  });

  it("leaves the wording and terms as they were when there is none, so what is already signed still counts", () => {
    expect(fast(null)).toEqual(terms());
    expect(Object.keys(fast(null))).not.toContain("maxPerSecond");
    expect(consentWording("shop.test", "ENG-1", fast(null))).toBe(consentWording("shop.test", "ENG-1", terms()));
  });

  it("can go down, or be brought in, without signing again, but not up or away", () => {
    expect(consentCovers(fast(5), fast(5))).toBe(true);
    expect(consentCovers(fast(5), fast(2))).toBe(true);
    expect(consentCovers(fast(null), fast(2))).toBe(true);
    expect(consentCovers(fast(5), fast(6))).toBe(false);
    expect(consentCovers(fast(5), fast(null))).toBe(false);
  });

  it("isn't trusted when it can't be read", () => {
    for (const n of [0, 51, 1.5, "5", null]) expect(consentCovers({ ...fast(5), maxPerSecond: n }, fast(2))).toBe(false);
  });
});

describe("consentCovers", () => {
  const agreed = terms({ slots: [slot(2, 9, 17), slot(3, 9, 17)], excluded: ["old.test"] });
  const covers = (o: Parameters<typeof terms>[0]) => consentCovers(agreed, terms({ slots: [slot(2, 9, 17), slot(3, 9, 17)], excluded: ["old.test"], ...o }));

  it("covers the same terms, and anything narrower", () => {
    expect(covers({})).toBe(true);
    expect(covers({ engagement: { window_end: "2026-11-20T00:00:00Z" } })).toBe(true);
    expect(covers({ slots: [slot(2, 10, 12)] })).toBe(true);
    expect(covers({ excluded: ["old.test", "more.test"] })).toBe(true);
    // The whole window was agreed, so any testing times in it were too.
    expect(consentCovers(terms(), terms({ slots: [slot(2, 9, 17)] }))).toBe(true);
    // Two agreed times that meet are one stretch of time.
    expect(consentCovers(terms({ slots: [slot(2, 9, 12), slot(2, 12, 17)] }), terms({ slots: [slot(2, 11, 13)] }))).toBe(true);
  });

  it("doesn't cover a wider window, more testing time, or a system taken off the exclusions", () => {
    expect(covers({ engagement: { window_start: "2026-10-31T00:00:00Z" } })).toBe(false);
    expect(covers({ engagement: { window_end: "2026-12-01T00:00:00Z" } })).toBe(false);
    expect(covers({ slots: [slot(2, 9, 18)] })).toBe(false);
    expect(covers({ slots: [slot(4, 9, 17)] })).toBe(false);
    // No testing times means the whole window.
    expect(covers({ slots: [] })).toBe(false);
    expect(covers({ excluded: [] })).toBe(false);
  });

  it("doesn't cover anything when what was agreed is missing or unreadable, or there is no window now", () => {
    for (const bad of [null, undefined, {}, "yes", { ...agreed, testingTimes: null }, { ...agreed, windowStart: "soon" }, { ...agreed, testingTimes: [{ startsAt: "x", endsAt: "y" }] }, { ...agreed, excludedHosts: [1] }]) expect(consentCovers(bad, terms())).toBe(false);
    expect(consentCovers(agreed, null)).toBe(false);
  });
});
