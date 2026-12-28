import { beforeEach, describe, expect, it, vi } from "vitest";

const state = vi.hoisted(() => ({
  enabled: true as boolean | Error,
  result: { ok: true, value: [] } as { ok: true; value: unknown[] } | { ok: false; error: string },
  window: null as null | [string, string],
}));
vi.mock("./publicAdvisories", () => ({
  publicAdvisoriesEnabled: () => (state.enabled instanceof Error ? Promise.reject(state.enabled) : Promise.resolve(state.enabled)),
  listAdvisoriesFirstPublishedBetween: (_c: unknown, from: string, to: string) => {
    state.window = [from, to];
    return Promise.resolve(state.result);
  },
}));

import { newAdvisoriesForBrief } from "./briefAdvisories";

const link = { slug: "nemesiis", name: "NemesIIS", summary: "x", firstPublishedAt: "2026-12-18T09:00:00Z" };

beforeEach(() => {
  state.enabled = true;
  state.result = { ok: true, value: [link] };
  state.window = null;
});

describe("newAdvisoriesForBrief", () => {
  it("loads the day before the brief's date when the pages are on", async () => {
    const warn = vi.fn();
    expect(await newAdvisoriesForBrief({} as never, "2026-12-19", warn)).toEqual([link]);
    expect(state.window).toEqual(["2026-12-18T00:00:00.000Z", "2026-12-19T00:00:00.000Z"]);
    expect(warn).not.toHaveBeenCalled();
  });

  it("returns nothing, without reading, when the pages are off", async () => {
    state.enabled = false;
    expect(await newAdvisoriesForBrief({} as never, "2026-12-19", vi.fn())).toEqual([]);
    expect(state.window).toBeNull();
  });

  it("returns nothing and warns, naming no advisory, when a read fails", async () => {
    const warn = vi.fn();
    state.result = { ok: false, error: "boom" };
    expect(await newAdvisoriesForBrief({} as never, "2026-12-19", warn)).toEqual([]);
    state.enabled = new Error("network");
    expect(await newAdvisoriesForBrief({} as never, "2026-12-19", warn)).toEqual([]);
    expect(warn).toHaveBeenCalledTimes(2);
    for (const [msg] of warn.mock.calls) expect(String(msg)).not.toContain("nemesiis");
  });
});
