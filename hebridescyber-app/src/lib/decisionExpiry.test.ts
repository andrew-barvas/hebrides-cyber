import { expect, it } from "vitest";
import { ENDING_SOON_DAYS, endingDecisions } from "./decisionExpiry";
import type { FindingRow } from "./findingsView";

const now = new Date("2026-12-25T12:00:00Z");
const inDays = (d: number) => new Date(now.getTime() + d * 86_400_000).toISOString();
const row = (title: string, state: string, expiresAt: string | null) => ({ host: "a.test", title, triage: { state, reason: "private", expiresAt } }) as unknown as FindingRow;

it("lists decisions that end soon, soonest first", () => {
  const got = endingDecisions([row("later", "accepted_risk", inDays(10)), row("sooner", "not_applicable", inDays(3)), row("far", "accepted_risk", inDays(ENDING_SOON_DAYS + 1)), row("open-ended", "accepted_risk", null)], now);
  expect(got).toEqual([
    { host: "a.test", title: "sooner", endsOn: inDays(3).slice(0, 10) },
    { host: "a.test", title: "later", endsOn: inDays(10).slice(0, 10) },
  ]);
});

it("leaves out snoozes, which are meant to come back, and findings nobody has decided on", () => {
  expect(endingDecisions([row("snooze", "snoozed", inDays(2)), { ...row("x", "accepted_risk", null), triage: null }], now)).toEqual([]);
});
