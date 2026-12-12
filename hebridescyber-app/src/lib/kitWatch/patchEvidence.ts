// Kit Watch patch evidence for the Cyber Essentials "security update
// management" control: high and critical fixes installed within 14 days, and
// no unsupported software. Pure, so the arithmetic is unit-tested.
//
// The 14-day clock starts when we told the customer (the alert's matched_at),
// not when the vendor released the fix: we can't see the release date for
// most kit, and the alert is the moment the customer could act. The
// dashboard labels it "days from alert", so it is never mistaken for the
// vendor's clock. A KEV flaw is high or critical by definition (attackers are
// using it), so every Kit Watch alert is in scope.
//
// An alert is closed by evidence only: the customer's own "updated on" date
// (patched_on), or the item's version no longer matching (cleared_at, set by
// a completed check). The first one recorded counts.
import { PATCH_WINDOW_DAYS } from "@/lib/deviceAgent/patchRule";
import type { KitEolState } from "./evaluate";

export { PATCH_WINDOW_DAYS };
const DAY_MS = 24 * 60 * 60 * 1000;

export type KitAlertRow = {
  id: string;
  kit_item_id: string | null;
  cve_id: string;
  confidence: "affected" | "possibly_affected";
  product: string;
  detected_version: string | null;
  kev_date_added: string | null;
  matched_at: string;
  notified_at: string | null;
  patched_on: string | null;
  resolution_note: string | null;
  resolved_at: string | null;
  cleared_at: string | null;
};

export type KitAlertState = "open" | "overdue" | "patched" | "patched_late";

const dayOf = (iso: string) => Date.UTC(Number(iso.slice(0, 4)), Number(iso.slice(5, 7)) - 1, Number(iso.slice(8, 10)));

/** The day the fix went in: the customer's date, else the day a check saw the new version. */
export function patchedDate(row: Pick<KitAlertRow, "patched_on" | "cleared_at">): string | null {
  return row.patched_on ?? (row.cleared_at ? row.cleared_at.slice(0, 10) : null);
}

/** Whole days from the alert to the fix (0 = the same day); null while open. */
export function daysToPatch(row: Pick<KitAlertRow, "matched_at" | "patched_on" | "cleared_at">): number | null {
  const fixed = patchedDate(row);
  if (!fixed) return null;
  return Math.max(0, Math.round((dayOf(fixed) - dayOf(row.matched_at)) / DAY_MS));
}

/** Whole days an alert has been open. */
export function daysOpen(row: Pick<KitAlertRow, "matched_at">, now: Date): number {
  return Math.max(0, Math.floor((now.getTime() - Date.parse(row.matched_at)) / DAY_MS));
}

export function alertState(row: Pick<KitAlertRow, "matched_at" | "patched_on" | "cleared_at">, now: Date): KitAlertState {
  const days = daysToPatch(row);
  if (days !== null) return days <= PATCH_WINDOW_DAYS ? "patched" : "patched_late";
  return daysOpen(row, now) > PATCH_WINDOW_DAYS ? "overdue" : "open";
}

export type KitItemForEvidence = { id: string; check_status: string; eol: KitEolState | null; quantity?: number | null };

export type KitWatchEvidence = {
  itemsTracked: number;
  /** Items whose last check completed (KEV and/or end of life). */
  itemsChecked: number;
  itemsNeedingDetail: number;
  openAlerts: number;
  overdueAlerts: number;
  patchedInWindow: number;
  patchedLate: number;
  medianDaysToPatch: number | null;
  unsupportedItems: number;
  approachingItems: number;
};

export function summariseKitWatch(items: KitItemForEvidence[], alerts: KitAlertRow[], now: Date): KitWatchEvidence {
  const kitIds = new Set(items.map((i) => i.id));
  const mine = alerts.filter((a) => a.kit_item_id && kitIds.has(a.kit_item_id));
  const states = mine.map((a) => alertState(a, now));
  const days = mine.map(daysToPatch).filter((d): d is number => d !== null).sort((a, b) => a - b);
  const median = days.length === 0 ? null : days.length % 2 ? days[(days.length - 1) / 2] : Math.round((days[days.length / 2 - 1] + days[days.length / 2]) / 2);
  return {
    itemsTracked: items.length,
    itemsChecked: items.filter((i) => i.check_status === "checked").length,
    itemsNeedingDetail: items.filter((i) => i.check_status === "version_needed" || i.check_status === "model_unknown").length,
    openAlerts: states.filter((s) => s === "open").length,
    overdueAlerts: states.filter((s) => s === "overdue").length,
    patchedInWindow: states.filter((s) => s === "patched").length,
    patchedLate: states.filter((s) => s === "patched_late").length,
    medianDaysToPatch: median,
    unsupportedItems: items.filter((i) => i.eol?.state === "unsupported").length,
    approachingItems: items.filter((i) => i.eol?.state === "approaching").length,
  };
}

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

/** The control's evidence and gaps from Kit Watch, and how it moves the control's status. */
export function kitWatchCeLines(e: KitWatchEvidence): { evidence: string[]; gaps: string[]; status: "fail" | "partial" | null } {
  const evidence: string[] = [];
  const gaps: string[] = [];
  if (e.itemsTracked === 0) return { evidence, gaps, status: null };

  if (e.overdueAlerts > 0) {
    gaps.push(`${plural(e.overdueAlerts, "actively exploited flaw", "actively exploited flaws")} on your office kit open for more than ${PATCH_WINDOW_DAYS} days (Kit Watch). Cyber Essentials requires high and critical fixes within ${PATCH_WINDOW_DAYS} days`);
  }
  if (e.openAlerts > 0) {
    gaps.push(`${plural(e.openAlerts, "actively exploited flaw", "actively exploited flaws")} on your office kit to fix within ${PATCH_WINDOW_DAYS} days of the alert (Kit Watch)`);
  }
  if (e.unsupportedItems > 0) {
    gaps.push(`${plural(e.unsupportedItems, "item", "items")} of office kit past end of life (Kit Watch). Cyber Essentials requires unsupported software to be removed or upgraded`);
  }
  if (e.patchedInWindow > 0) {
    evidence.push(
      `${plural(e.patchedInWindow, "Kit Watch alert", "Kit Watch alerts")} fixed within ${PATCH_WINDOW_DAYS} days${e.medianDaysToPatch !== null ? ` (median ${plural(e.medianDaysToPatch, "day", "days")} from alert to update)` : ""}`
    );
  }
  if (e.patchedLate > 0) evidence.push(`${plural(e.patchedLate, "Kit Watch alert was", "Kit Watch alerts were")} fixed, but after ${PATCH_WINDOW_DAYS} days`);
  if (gaps.length === 0 && e.itemsChecked > 0) {
    evidence.push(`${plural(e.itemsChecked, "office kit item", "office kit items")} checked in Kit Watch: no known actively exploited issues and none past end of life`);
  }
  if (e.itemsNeedingDetail > 0) {
    evidence.push(`${plural(e.itemsNeedingDetail, "Kit Watch item needs", "Kit Watch items need")} a version or model before we can check it`);
  }
  const status = e.overdueAlerts > 0 || e.unsupportedItems > 0 ? "fail" : e.openAlerts > 0 ? "partial" : null;
  return { evidence, gaps, status };
}
