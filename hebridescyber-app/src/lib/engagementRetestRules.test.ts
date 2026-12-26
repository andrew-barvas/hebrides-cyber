import { describe, expect, it } from "vitest";
import { canRetestItem, retestPermission, retestTerms, retestUntil } from "./engagementRetestRules";

const now = new Date("2026-12-23T00:00:00Z");
const terms = (over: Partial<Parameters<typeof retestTerms>[0]> = {}) => retestTerms({ state: "reported", included: 2, days: 60, publishedAt: "2026-12-10T00:00:00Z", statuses: [], now, ...over });

describe("retestTerms", () => {
  it("counts what was used, but not what was declined or cancelled", () => {
    expect(terms()).toEqual({ included: 2, left: 2, askBefore: "2027-02-08T00:00:00.000Z", problem: null });
    expect(terms({ statuses: ["declined", "cancelled", "done"] })).toMatchObject({ left: 1, problem: null });
  });
  it.each([
    ["one is open", { statuses: ["requested"] }, /already waiting/],
    ["all are used", { statuses: ["done", "done"] }, /All 2 retests/],
    ["none are included", { included: 0 }, /aren't included/],
    ["it is too late", { publishedAt: "2026-10-01T00:00:00Z" }, /until 2026-11-30/],
    ["the report isn't out", { publishedAt: null }, /published/],
    ["testing was stopped", { state: "aborted" as const }, /new engagement/],
  ])("refuses when %s", (_why, over, words) => {
    expect(terms(over).problem).toMatch(words);
  });
});

it("asks for permission on named systems, with an end date 30 days on", () => {
  expect(retestPermission(["a.example", "b.example"], retestUntil(now))).toMatch(/again on a\.example, b\.example until 2027-01-22/);
});

it("offers only findings worth testing again", () => {
  expect(canRetestItem({ outcome: "confirmed", retest_status: "still_present" })).toBe(true);
  expect(canRetestItem({ outcome: "confirmed", retest_status: "fixed" })).toBe(false);
  expect(canRetestItem({ outcome: "false_positive", retest_status: "not_retested" })).toBe(false);
});
