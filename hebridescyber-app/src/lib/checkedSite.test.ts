// @vitest-environment jsdom
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { checkedSite, forgetCheckedSite, rememberCheckedSite } from "./checkedSite";

const NOW = Date.parse("2026-12-26T12:00:00Z");
const HOUR = 60 * 60 * 1000;

beforeEach(() => {
  localStorage.clear();
});
afterEach(() => {
  vi.restoreAllMocks();
});

describe("checkedSite", () => {
  it("gives back the site's origin until a day has passed, then drops it", () => {
    rememberCheckedSite("https://example.com/shop?q=1", NOW);
    expect(checkedSite(NOW + 23 * HOUR)).toBe("https://example.com");
    expect(checkedSite(NOW + 24 * HOUR)).toBeNull();
    expect(localStorage.length).toBe(0);
  });

  it("forgets on request", () => {
    rememberCheckedSite("https://example.com", NOW);
    forgetCheckedSite();
    expect(checkedSite(NOW)).toBeNull();
  });

  it.each([
    ["not JSON", "nonsense"],
    ["not an object", "null"],
    ["no time", JSON.stringify({ url: "https://example.com" })],
    ["a time in the future", JSON.stringify({ url: "https://example.com", at: NOW + HOUR })],
    ["a script address", JSON.stringify({ url: "javascript:alert(1)", at: NOW })],
    ["not an address", JSON.stringify({ url: "example", at: NOW })],
  ])("ignores and clears a stored value that is %s", (_name, stored) => {
    localStorage.setItem("hc-checked-site", stored);
    expect(checkedSite(NOW)).toBeNull();
    expect(localStorage.length).toBe(0);
  });

  it("does nothing when the browser blocks storage", () => {
    for (const method of ["getItem", "setItem", "removeItem"] as const) {
      vi.spyOn(Storage.prototype, method).mockImplementation(() => {
        throw new Error("blocked");
      });
    }
    expect(() => rememberCheckedSite("https://example.com")).not.toThrow();
    expect(checkedSite()).toBeNull();
  });
});
