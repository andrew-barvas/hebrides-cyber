import { describe, expect, it } from "vitest";
import { FINDING_STATUSES } from "./findingStatus";
import { FIX_STATE_LABELS, exposureFixState, scanFixState, testFixState } from "./fixState";
import { EXPOSURE_STATUSES } from "./threatWatch/transitions";

describe("scanFixState", () => {
  it.each([
    ["open", "open"],
    ["in_progress", "in_progress"],
    ["mitigated", "in_progress"],
    ["awaiting_validation", "fixed_unchecked"],
    ["accepted_risk", "risk_accepted"],
    ["false_positive", "not_affected"],
    ["not_applicable", "not_affected"],
    ["snoozed", "open"],
    ["resolved", "confirmed_fixed"],
  ] as const)("%s is %s", (status, state) => {
    expect(scanFixState({ status, assigned: false })).toBe(state);
  });

  it("drops a claimed fix once a later scan still sees it", () => {
    expect(scanFixState({ status: "awaiting_validation", assigned: true, stillDetected: true })).toBe("in_progress");
  });

  it("says assigned only while nobody has started", () => {
    expect(scanFixState({ status: "open", assigned: true })).toBe("assigned");
    expect(scanFixState({ status: "in_progress", assigned: true })).toBe("in_progress");
  });
});

describe("exposureFixState", () => {
  it.each([
    ["open", "open"],
    ["in_progress", "in_progress"],
    ["patched_unverified", "fixed_unchecked"],
    ["verified_fixed", "confirmed_fixed"],
    ["no_longer_seen", "no_longer_seen"],
    ["risk_requested", "open"],
    ["risk_accepted", "risk_accepted"],
    ["not_affected", "not_affected"],
  ] as const)("%s is %s", (status, state) => {
    expect(exposureFixState(status, false)).toBe(state);
  });
});

describe("testFixState", () => {
  const work = (status: "open" | "in_progress" | "fixed", at = "2026-12-10T00:00:00Z") => ({ status, status_at: at });
  it("is confirmed fixed only by a retest", () => {
    expect(testFixState({ retest: "fixed", retestedAt: "2026-12-01T00:00:00Z", work: work("open"), assigned: true })).toBe("confirmed_fixed");
    expect(testFixState({ retest: "not_retested", retestedAt: null, work: work("fixed"), assigned: true })).toBe("fixed_unchecked");
  });
  it("reopens when a retest still finds it, until someone fixes it again", () => {
    const failed = { retest: "still_present" as const, assigned: true };
    expect(testFixState({ ...failed, retestedAt: "2026-12-11T00:00:00Z", work: work("fixed") })).toBe("in_progress");
    expect(testFixState({ ...failed, retestedAt: "2026-12-09T00:00:00Z", work: work("fixed") })).toBe("fixed_unchecked");
  });
  it("reopens when a scan sees it again after the retest, whatever was said before that", () => {
    const back = { retest: "fixed" as const, retestedAt: "2026-12-11T00:00:00Z", returnedAt: "2026-12-15T00:00:00Z", assigned: false };
    expect(testFixState({ ...back, work: work("fixed") })).toBe("open");
    expect(testFixState({ ...back, work: work("in_progress"), assigned: true })).toBe("assigned");
    expect(testFixState({ ...back, work: work("in_progress", "2026-12-16T00:00:00Z") })).toBe("in_progress");
    expect(testFixState({ ...back, work: work("fixed", "2026-12-16T00:00:00Z") })).toBe("fixed_unchecked");
    expect(testFixState({ ...back, returnedAt: null, work: work("open") })).toBe("confirmed_fixed");
  });
  it("otherwise follows the person working on it", () => {
    const base = { retest: "not_retested" as const, retestedAt: null };
    expect(testFixState({ ...base, work: null, assigned: false })).toBe("open");
    expect(testFixState({ ...base, work: work("open"), assigned: true })).toBe("assigned");
    expect(testFixState({ ...base, work: work("in_progress"), assigned: false })).toBe("in_progress");
  });
});

it("only a check of ours can lead to confirmed fixed", () => {
  // "resolved" and "verified_fixed" are set by a scan or fresh evidence, never by a person.
  expect(FINDING_STATUSES.filter((s) => scanFixState({ status: s, assigned: false }) === "confirmed_fixed")).toEqual(["resolved"]);
  expect(EXPOSURE_STATUSES.filter((s) => exposureFixState(s, false) === "confirmed_fixed")).toEqual(["verified_fixed"]);
  expect(FIX_STATE_LABELS.fixed_unchecked).toBe("Fixed, not checked yet");
});
