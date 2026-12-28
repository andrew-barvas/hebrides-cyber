import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const state = vi.hoisted(() => ({ answer: (() => Promise.resolve(true)) as () => Promise<boolean>, calls: 0 }));
vi.mock("./publicAdvisories", () => ({
  publicAdvisoriesEnabled: () => {
    state.calls++;
    return state.answer();
  },
}));

import { clearAdvisoryNavCache, showAdvisoryLinks } from "./advisoryNav";

beforeEach(() => {
  vi.useFakeTimers();
  clearAdvisoryNavCache();
  state.calls = 0;
  state.answer = () => Promise.resolve(true);
});
afterEach(() => {
  vi.useRealTimers();
});

describe("showAdvisoryLinks", () => {
  it("follows the switch, reading it at most once a minute however many pages ask", async () => {
    expect(await Promise.all([showAdvisoryLinks({} as never), showAdvisoryLinks({} as never)])).toEqual([true, true]);
    expect(state.calls).toBe(1);
    state.answer = () => Promise.resolve(false);
    expect(await showAdvisoryLinks({} as never)).toBe(true);
    vi.advanceTimersByTime(60_000);
    expect(await showAdvisoryLinks({} as never)).toBe(false);
  });

  it("hides the links when the read fails", async () => {
    state.answer = () => Promise.reject(new Error("network"));
    expect(await showAdvisoryLinks({} as never)).toBe(false);
  });

  it("never holds a page up: a slow read hides the links after a second", async () => {
    state.answer = () => new Promise(() => {});
    const shown = showAdvisoryLinks({} as never);
    await vi.advanceTimersByTimeAsync(1000);
    expect(await shown).toBe(false);
  });
});
