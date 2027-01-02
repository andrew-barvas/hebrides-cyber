// @vitest-environment jsdom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { forgetLastUse, IDLE_SIGN_OUT_KEY, idleSignOutDue, idleSignOutMinutes, LAST_USED_KEY, setIdleSignOut, signInLeftIdle } from "./idleSignOut";

const MIN = 60_000;
const NOW = Date.parse("2027-01-01T12:00:00Z");
const token = (signedIn: number) => `h.${btoa(JSON.stringify({ amr: [{ method: "otp", timestamp: signedIn / 1000 }] }))}.s`;

beforeEach(() => localStorage.clear());
afterEach(() => {
  vi.restoreAllMocks();
});

describe("the choice", () => {
  it("is off until someone makes it, and can be turned off again", () => {
    expect(idleSignOutMinutes()).toBeNull();
    expect(setIdleSignOut(60)).toBe(true);
    expect(idleSignOutMinutes()).toBe(60);
    expect(setIdleSignOut(null)).toBe(true);
    expect(idleSignOutMinutes()).toBeNull();
  });

  it("takes only the times offered", () => {
    for (const bad of ["1", "-30", "soon"]) {
      localStorage.setItem(IDLE_SIGN_OUT_KEY, bad);
      expect(idleSignOutMinutes()).toBeNull();
    }
  });

  it("says when the browser wouldn't keep it", () => {
    vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new Error("blocked");
    });
    expect(setIdleSignOut(30)).toBe(false);
  });
});

describe("when it is due", () => {
  it("is after the time chosen, and never while it is off", () => {
    expect(idleSignOutDue(NOW - 999 * MIN, NOW)).toBe(false);
    setIdleSignOut(30);
    expect(idleSignOutDue(NOW - 29 * MIN, NOW)).toBe(false);
    expect(idleSignOutDue(NOW - 30 * MIN, NOW)).toBe(true);
  });

  it("isn't for a browser with no last use on record, or a clock that was put back", () => {
    setIdleSignOut(30);
    expect(idleSignOutDue(0, NOW)).toBe(false);
    expect(idleSignOutDue(NOW + 999 * MIN, NOW)).toBe(false);
  });

  it("ends the sign-in that was left, not one made since", () => {
    setIdleSignOut(30);
    localStorage.setItem(LAST_USED_KEY, String(NOW - 120 * MIN));
    expect(signInLeftIdle(token(NOW - 300 * MIN), NOW)).toBe(true);
    expect(signInLeftIdle(token(NOW - 5 * MIN), NOW)).toBe(false);
    forgetLastUse();
    expect(signInLeftIdle(token(NOW - 300 * MIN), NOW)).toBe(false);
  });
});
