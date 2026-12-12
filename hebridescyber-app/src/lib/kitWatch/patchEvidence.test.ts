import { describe, expect, it } from "vitest";
import { assessCeReadiness } from "@/lib/cyberEssentialsReadiness";
import { PATCH_WINDOW_DAYS, alertState, daysOpen, daysToPatch, kitWatchCeLines, patchedDate, summariseKitWatch, type KitAlertRow } from "./patchEvidence";

const NOW = new Date("2026-12-03T12:00:00Z");

const alert = (over: Partial<KitAlertRow> = {}): KitAlertRow => ({
  id: "a1",
  kit_item_id: "item-1",
  cve_id: "CVE-2024-21762",
  confidence: "affected",
  product: "FortiGate",
  detected_version: "7.2.4",
  kev_date_added: "2024-02-09",
  matched_at: "2026-11-25T09:00:00Z",
  notified_at: "2026-11-25T09:00:05Z",
  patched_on: null,
  resolution_note: null,
  resolved_at: null,
  cleared_at: null,
  ...over,
});

describe("days to patch", () => {
  it("counts whole days from the alert to the customer's date, else the clearing check", () => {
    expect(daysToPatch(alert({ patched_on: "2026-11-25" }))).toBe(0);
    expect(daysToPatch(alert({ patched_on: "2026-12-01" }))).toBe(6);
    expect(daysToPatch(alert({ cleared_at: "2026-12-02T03:00:00Z" }))).toBe(7);
    expect(daysToPatch(alert({ patched_on: "2026-11-30", cleared_at: "2026-12-02T03:00:00Z" }))).toBe(5);
    expect(daysToPatch(alert())).toBeNull();
    expect(patchedDate(alert({ cleared_at: "2026-12-02T03:00:00Z" }))).toBe("2026-12-02");
  });

  it("never goes negative", () => {
    expect(daysToPatch(alert({ patched_on: "2026-11-20" }))).toBe(0);
  });

  it("applies the 14-day rule to open and fixed alerts", () => {
    expect(PATCH_WINDOW_DAYS).toBe(14);
    expect(alertState(alert(), NOW)).toBe("open");
    expect(daysOpen(alert(), NOW)).toBe(8);
    expect(alertState(alert({ matched_at: "2026-11-10T00:00:00Z" }), NOW)).toBe("overdue");
    expect(alertState(alert({ patched_on: "2026-12-09" }), NOW)).toBe("patched");
    expect(alertState(alert({ patched_on: "2026-12-10" }), NOW)).toBe("patched_late");
  });
});

describe("summariseKitWatch", () => {
  const items = [
    { id: "item-1", check_status: "checked", eol: null },
    { id: "item-2", check_status: "checked", eol: { product: "fortios", cycle: "7.0", state: "unsupported" as const, eolDate: "2025-09-30" } },
    { id: "item-3", check_status: "version_needed", eol: { product: "macos", cycle: "14", state: "approaching" as const, eolDate: "2027-01-01" } },
    { id: "item-4", check_status: "model_unknown", eol: null },
  ];

  it("counts items, alerts and the median days to patch, ignoring other items' rows", () => {
    const e = summariseKitWatch(
      items,
      [
        alert({ id: "1" }),
        alert({ id: "2", matched_at: "2026-11-01T00:00:00Z" }),
        alert({ id: "3", patched_on: "2026-11-27" }),
        alert({ id: "4", patched_on: "2026-11-29" }),
        alert({ id: "5", matched_at: "2026-10-01T00:00:00Z", patched_on: "2026-11-01" }),
        alert({ id: "6", kit_item_id: "someone-else" }),
        alert({ id: "7", kit_item_id: null }),
      ],
      NOW
    );
    expect(e).toEqual({
      itemsTracked: 4,
      itemsChecked: 2,
      itemsNeedingDetail: 2,
      openAlerts: 1,
      overdueAlerts: 1,
      patchedInWindow: 2,
      patchedLate: 1,
      medianDaysToPatch: 4,
      unsupportedItems: 1,
      approachingItems: 1,
    });
  });

  it("takes the middle of an odd count and is null with nothing fixed", () => {
    expect(summariseKitWatch(items, [alert({ patched_on: "2026-11-26" }), alert({ patched_on: "2026-11-28" }), alert({ patched_on: "2026-12-01" })], NOW).medianDaysToPatch).toBe(3);
    expect(summariseKitWatch(items, [], NOW).medianDaysToPatch).toBeNull();
  });
});

const evidence = (over: Partial<ReturnType<typeof summariseKitWatch>> = {}) => ({
  itemsTracked: 3,
  itemsChecked: 3,
  itemsNeedingDetail: 0,
  openAlerts: 0,
  overdueAlerts: 0,
  patchedInWindow: 0,
  patchedLate: 0,
  medianDaysToPatch: null,
  unsupportedItems: 0,
  approachingItems: 0,
  ...over,
});

describe("kitWatchCeLines", () => {
  it("adds nothing when no kit is tracked", () => {
    expect(kitWatchCeLines(evidence({ itemsTracked: 0 }))).toEqual({ evidence: [], gaps: [], status: null });
  });

  it("says 'no known actively exploited issues', never 'secure'", () => {
    const lines = kitWatchCeLines(evidence());
    expect(lines.status).toBeNull();
    expect(lines.evidence).toEqual(["3 office kit items checked in Kit Watch: no known actively exploited issues and none past end of life"]);
    expect(JSON.stringify(lines)).not.toMatch(/\b(safe|secure)\b/i);
  });

  it("fails on an overdue alert or end-of-life kit, and is partial on an open one", () => {
    expect(kitWatchCeLines(evidence({ overdueAlerts: 1 })).status).toBe("fail");
    expect(kitWatchCeLines(evidence({ unsupportedItems: 2 })).gaps[0]).toMatch(/2 items of office kit past end of life/);
    expect(kitWatchCeLines(evidence({ unsupportedItems: 1 })).status).toBe("fail");
    const open = kitWatchCeLines(evidence({ openAlerts: 1 }));
    expect(open.status).toBe("partial");
    expect(open.gaps).toEqual(["1 actively exploited flaw on your office kit to fix within 14 days of the alert (Kit Watch)"]);
  });

  it("records days-to-patch evidence and items needing detail", () => {
    const lines = kitWatchCeLines(evidence({ patchedInWindow: 2, patchedLate: 1, medianDaysToPatch: 1, itemsNeedingDetail: 1 }));
    expect(lines.evidence).toEqual([
      "2 Kit Watch alerts fixed within 14 days (median 1 day from alert to update)",
      "1 Kit Watch alert was fixed, but after 14 days",
      "3 office kit items checked in Kit Watch: no known actively exploited issues and none past end of life",
      "1 Kit Watch item needs a version or model before we can check it",
    ]);
  });
});

describe("assessCeReadiness with Kit Watch evidence", () => {
  const control = (r: ReturnType<typeof assessCeReadiness>) => r.controls.find((c) => c.control === "Security update management")!;

  it("is unchanged without it", () => {
    expect(assessCeReadiness([])).toEqual(assessCeReadiness([], {}));
    expect(control(assessCeReadiness([], { kitWatch: null })).status).toBe("pass");
  });

  it("adds a passing line when kit is clean", () => {
    const c = control(assessCeReadiness([], { kitWatch: evidence() }));
    expect(c.status).toBe("pass");
    expect(c.evidence).toContain("3 office kit items checked in Kit Watch: no known actively exploited issues and none past end of life");
  });

  it("fails the control on an overdue kit alert and drops the 'up to date' line", () => {
    const c = control(assessCeReadiness([], { kitWatch: evidence({ overdueAlerts: 1 }) }));
    expect(c.status).toBe("fail");
    expect(c.evidence).not.toContain("Software components are up to date with no known vulnerabilities");
    expect(c.gaps[0]).toMatch(/open for more than 14 days/);
  });

  it("makes the control partial on an open one", () => {
    expect(control(assessCeReadiness([], { kitWatch: evidence({ openAlerts: 2 }) })).status).toBe("partial");
  });

  it("leaves other controls alone", () => {
    const withKit = assessCeReadiness([], { kitWatch: evidence({ overdueAlerts: 1 }) });
    const without = assessCeReadiness([]);
    expect(withKit.controls.filter((c) => c.control !== "Security update management")).toEqual(without.controls.filter((c) => c.control !== "Security update management"));
    expect(withKit.overall_status).toBe("not-ready");
  });
});
