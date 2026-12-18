import { describe, it, expect } from "vitest";
import { daysUntil, decideReverification, freshExpiry, isDueForRecheck, isVerificationCurrent, type ReverifyRow } from "./verificationExpiry";

const NOW = new Date("2026-12-18T06:00:00Z");
const inDays = (d: number) => new Date(NOW.getTime() + d * 86_400_000).toISOString();
const row = (over: Partial<ReverifyRow> = {}): ReverifyRow => ({
  verified_at: "2026-09-01T00:00:00Z",
  expires_at: inDays(10),
  last_checked_at: null,
  expiry_notice_stage: null,
  ...over,
});

describe("isVerificationCurrent", () => {
  it("needs verified_at and an expiry still ahead", () => {
    expect(isVerificationCurrent({ verified_at: "2026-09-01T00:00:00Z", expires_at: inDays(1) }, NOW)).toBe(true);
    expect(isVerificationCurrent({ verified_at: "2026-09-01T00:00:00Z", expires_at: NOW.toISOString() }, NOW)).toBe(false);
    expect(isVerificationCurrent({ verified_at: null, expires_at: inDays(30) }, NOW)).toBe(false);
    expect(isVerificationCurrent(null, NOW)).toBe(false);
  });

  it("still counts a row with no expiry yet (written before migration 106 was backfilled)", () => {
    expect(isVerificationCurrent({ verified_at: "2026-09-01T00:00:00Z", expires_at: null }, NOW)).toBe(true);
    expect(isVerificationCurrent({ verified_at: "2026-09-01T00:00:00Z" }, NOW)).toBe(true);
  });
});

describe("isDueForRecheck", () => {
  it("is due inside the last 14 days and up to 30 days after", () => {
    expect(isDueForRecheck(row({ expires_at: inDays(14) }), NOW)).toBe(true);
    expect(isDueForRecheck(row({ expires_at: inDays(-29) }), NOW)).toBe(true);
    expect(isDueForRecheck(row({ expires_at: inDays(15) }), NOW)).toBe(false);
    expect(isDueForRecheck(row({ expires_at: inDays(-31) }), NOW)).toBe(false);
  });

  it("checks a row at most once in 20 hours, however often the job runs", () => {
    expect(isDueForRecheck(row({ last_checked_at: new Date(NOW.getTime() - 19 * 3_600_000).toISOString() }), NOW)).toBe(false);
    expect(isDueForRecheck(row({ last_checked_at: new Date(NOW.getTime() - 21 * 3_600_000).toISOString() }), NOW)).toBe(true);
  });

  it("skips an unverified row or one with no expiry", () => {
    expect(isDueForRecheck(row({ verified_at: null }), NOW)).toBe(false);
    expect(isDueForRecheck(row({ expires_at: null }), NOW)).toBe(false);
  });
});

describe("decideReverification", () => {
  it("renews for 90 days on a pass and clears any notice", () => {
    const d = decideReverification(row({ expiry_notice_stage: "t3" }), true, NOW);
    expect(d).toEqual({ patch: { expires_at: freshExpiry(NOW), last_checked_at: NOW.toISOString(), expiry_notice_stage: null }, notice: null, renewed: true });
    expect(freshExpiry(NOW)).toBe(inDays(90));
  });

  it.each([
    [10, null, "t14"],
    [3, null, "t3"],
    [3, "t14", "t3"],
    [0, "t3", "expired"],
    [-5, null, "expired"],
  ] as const)("on a miss with %i day(s) left after %s, sends %s", (days, sent, expected) => {
    const d = decideReverification(row({ expires_at: inDays(days), expiry_notice_stage: sent }), false, NOW);
    expect(d.notice).toBe(expected);
    expect(d.patch).toEqual({ last_checked_at: NOW.toISOString(), expiry_notice_stage: expected });
    expect(d.renewed).toBe(false);
  });

  it("sends each notice once, and never steps back down", () => {
    expect(decideReverification(row({ expires_at: inDays(10), expiry_notice_stage: "t14" }), false, NOW).notice).toBeNull();
    const after = decideReverification(row({ expires_at: inDays(10), expiry_notice_stage: "t3" }), false, NOW);
    expect(after.notice).toBeNull();
    expect(after.patch.expiry_notice_stage).toBe("t3");
    expect(decideReverification(row({ expires_at: inDays(-2), expiry_notice_stage: "expired" }), false, NOW).notice).toBeNull();
  });
});

describe("daysUntil", () => {
  it("rounds up, and is 0 once lapsed", () => {
    expect(daysUntil(inDays(2.5), NOW)).toBe(3);
    expect(daysUntil(inDays(-1), NOW)).toBe(0);
  });
});
