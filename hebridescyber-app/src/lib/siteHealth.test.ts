import { describe, expect, it } from "vitest";
import { formatBytes, formatMs, slowedDown } from "./siteHealth";

describe("slowedDown", () => {
  // Newest first, not counting this scan.
  const usual = [1000, 1100, 900, 1000];
  it("needs two slow scans in a row", () => {
    expect(slowedDown(4000, [3900, ...usual])).toEqual({ nowMs: 4000, usualMs: 1000 });
    expect(slowedDown(4000, usual)).toBeNull();
    expect(slowedDown(1000, [3900, ...usual])).toBeNull();
  });
  it("speaks once: the third slow scan in a row says nothing", () => {
    expect(slowedDown(4000, [4000, 3900, ...usual])).toBeNull();
  });
  it("needs a slowdown a visitor would notice, both in share and in seconds", () => {
    expect(slowedDown(1900, [1900, ...usual])).toBeNull(); // nearly double, but under a second and a half more
    expect(slowedDown(7600, [7600, 6000, 6000, 6000])).toBeNull(); // 1.6 s more, but only a quarter slower
  });
  it("needs three earlier scans to know what is usual, and one odd one doesn't move it", () => {
    expect(slowedDown(4000, [3900, 1000, 1000])).toBeNull();
    expect(slowedDown(4000, [3900, 1000, 9000, 1000])).toEqual({ nowMs: 4000, usualMs: 1000 });
  });
  it("says nothing when this visit couldn't be timed", () => expect(slowedDown(null, [3900, ...usual])).toBeNull());
});

describe("wording", () => {
  it("shows times and sizes a person can read, and says when they aren't known", () => {
    expect([null, 120, 999, 1000, 2460].map(formatMs)).toEqual(["Not measured", "120 ms", "999 ms", "1.0 s", "2.5 s"]);
    expect([null, 0, 900, 25_400, 3_456_000].map(formatBytes)).toEqual(["Unknown", "0 KB", "1 KB", "25 KB", "3.5 MB"]);
  });
});
