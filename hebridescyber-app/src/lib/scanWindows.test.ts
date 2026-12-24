import { describe, it, expect } from "vitest";
import { MIN_WINDOW_MINUTES, isWithinScanWindow, scanWindowProblem, windowMinutes, type ScanWindow, windowOpenedAt, windowSlackMs } from "./scanWindows";

describe("isWithinScanWindow", () => {
  it("returns true when no window is set", () => {
    const window: ScanWindow = { startTime: null, endTime: null, timezone: "UTC" };
    expect(isWithinScanWindow(window, new Date("2026-09-14T14:00:00Z"))).toBe(true);
  });

  it("returns true when only start is set (incomplete window)", () => {
    const window: ScanWindow = { startTime: "02:00", endTime: null, timezone: "UTC" };
    expect(isWithinScanWindow(window, new Date("2026-09-14T14:00:00Z"))).toBe(true);
  });

  it("allows scans within a daytime window", () => {
    const window: ScanWindow = { startTime: "02:00", endTime: "06:00", timezone: "UTC" };
    expect(isWithinScanWindow(window, new Date("2026-09-14T03:00:00Z"))).toBe(true);
  });

  it("blocks scans outside a daytime window", () => {
    const window: ScanWindow = { startTime: "02:00", endTime: "06:00", timezone: "UTC" };
    expect(isWithinScanWindow(window, new Date("2026-09-14T14:00:00Z"))).toBe(false);
  });

  it("handles overnight windows (start > end)", () => {
    const window: ScanWindow = { startTime: "22:00", endTime: "06:00", timezone: "UTC" };
    expect(isWithinScanWindow(window, new Date("2026-09-14T23:00:00Z"))).toBe(true);
    expect(isWithinScanWindow(window, new Date("2026-09-14T03:00:00Z"))).toBe(true);
    expect(isWithinScanWindow(window, new Date("2026-09-14T12:00:00Z"))).toBe(false);
  });

  it("respects timezone conversion", () => {
    // 14:00 UTC = 15:00 Europe/London (BST, UTC+1 in summer)
    const window: ScanWindow = { startTime: "14:00", endTime: "16:00", timezone: "Europe/London" };
    // 14:00 UTC → 15:00 BST → within [14:00, 16:00) London time
    expect(isWithinScanWindow(window, new Date("2026-09-14T14:00:00Z"))).toBe(true);
  });

  it("returns true for invalid timezone (fail-open)", () => {
    const window: ScanWindow = { startTime: "02:00", endTime: "06:00", timezone: "Invalid/Zone" };
    expect(isWithinScanWindow(window, new Date("2026-09-14T14:00:00Z"))).toBe(true);
  });

  it("returns true for invalid time format (fail-open)", () => {
    const window: ScanWindow = { startTime: "25:00", endTime: "06:00", timezone: "UTC" };
    expect(isWithinScanWindow(window, new Date("2026-09-14T14:00:00Z"))).toBe(true);
  });

  it("boundary: exactly at start time is within window", () => {
    const window: ScanWindow = { startTime: "03:00", endTime: "06:00", timezone: "UTC" };
    expect(isWithinScanWindow(window, new Date("2026-09-14T03:00:00Z"))).toBe(true);
  });

  it("boundary: exactly at end time is outside window", () => {
    const window: ScanWindow = { startTime: "03:00", endTime: "06:00", timezone: "UTC" };
    expect(isWithinScanWindow(window, new Date("2026-09-14T06:00:00Z"))).toBe(false);
  });

  it("obeys a window the way the database returns it, with seconds", () => {
    const window: ScanWindow = { startTime: "22:00:00", endTime: "06:00:00", timezone: "UTC" };
    expect(isWithinScanWindow(window, new Date("2026-09-14T12:00:00Z"))).toBe(false);
    expect(isWithinScanWindow(window, new Date("2026-09-14T23:00:00Z"))).toBe(true);
  });
});

describe("windowMinutes", () => {
  it("measures daytime and overnight windows, and is null with none set", () => {
    expect(windowMinutes({ startTime: "09:00", endTime: "17:30", timezone: "UTC" })).toBe(510);
    expect(windowMinutes({ startTime: "22:00:00", endTime: "06:00:00", timezone: "UTC" })).toBe(480);
    expect(windowMinutes({ startTime: null, endTime: null, timezone: "UTC" })).toBeNull();
  });
});

describe("scanWindowProblem", () => {
  const w = (startTime: string | null, endTime: string | null, timezone = "Europe/London") => scanWindowProblem({ startTime, endTime, timezone });
  it("accepts no window, and one that is long enough", () => {
    expect(w(null, null)).toBeNull();
    expect(w("22:00", "06:00")).toBeNull();
    expect(w("22:00", "02:00")).toBeNull();
  });
  it("refuses one end without the other", () => {
    expect(w("22:00", null)).toMatch(/both/);
  });
  it("refuses a time that isn't one", () => {
    expect(w("25:00", "06:00")).toMatch(/time/);
  });
  it("refuses a window that never opens, or is too short to rely on", () => {
    expect(MIN_WINDOW_MINUTES).toBe(240);
    expect(w("22:00", "22:00")).toMatch(/4 hours/);
    expect(w("22:00", "01:59")).toMatch(/4 hours/);
  });
  it("refuses a time zone it doesn't know, which would otherwise mean no window at all", () => {
    expect(w("22:00", "06:00", "Mars/Base")).toMatch(/time zone/);
  });
});

describe("windowOpenedAt", () => {
  const night = { startTime: "22:00", endTime: "06:00", timezone: "UTC" };
  it("finds the evening before for an overnight window, and nothing when it's shut or unset", () => {
    expect(windowOpenedAt(night, new Date("2026-12-24T03:00:00Z"))?.toISOString()).toBe("2026-12-23T21:59:00.000Z");
    expect(windowOpenedAt(night, new Date("2026-12-24T12:00:00Z"))).toBeNull();
    expect(windowOpenedAt({ startTime: null, endTime: null, timezone: "UTC" }, new Date("2026-12-24T03:00:00Z"))).toBeNull();
  });
});

describe("windowSlackMs", () => {
  it("is never so long that one window holds two daily scans", () => {
    expect(windowSlackMs({ startTime: "22:00", endTime: "06:00", timezone: "UTC" })).toBe(6 * 3_600_000);
    expect(windowSlackMs({ startTime: "00:00", endTime: "23:00", timezone: "UTC" })).toBe(3_600_000);
  });
});
