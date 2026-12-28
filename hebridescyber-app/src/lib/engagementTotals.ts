// The numbers at the top of the admin Engagements list: what needs attention
// across every account. Read separately from the list, which stops at its
// newest 200, so an old engagement still open is counted.
import type { SupabaseClient } from "@supabase/supabase-js";
import type { EngagementRow } from "./engagements";
import { isWindowOpen } from "./exploitability/scope/engagementState";
import { readAllRows } from "./pagedRead";

const DAY_MS = 86_400_000;
export const ENDING_SOON_DAYS = 7;

export type EngagementTotals = {
  /** Booked or scoped: not signed yet. */
  settingUp: number;
  /** Signed, and the testing window is open now. */
  testing: number;
  /** Of `testing`, those whose window closes within ENDING_SOON_DAYS. */
  endingSoon: number;
  /** Signed, but the window or the engagement has ended and nobody has moved it on. */
  overdue: number;
  /** Testing finished, engagement not closed. */
  reporting: number;
};

type Row = Pick<EngagementRow, "id" | "state" | "window_start" | "window_end" | "expires_at">;

export function engagementTotals(rows: Row[], now: Date): EngagementTotals {
  const totals: EngagementTotals = { settingUp: 0, testing: 0, endingSoon: 0, overdue: 0, reporting: 0 };
  const passed = (iso: string | null) => iso !== null && Date.parse(iso) <= now.getTime();
  for (const e of rows) {
    if (e.state === "booked" || e.state === "scoped") totals.settingUp++;
    else if (e.state === "reported") totals.reporting++;
    else if (e.state === "authorised" || e.state === "in_window") {
      if (passed(e.window_end) || passed(e.expires_at)) totals.overdue++;
      else if (isWindowOpen(e.window_start, e.window_end, now)) {
        totals.testing++;
        if (Date.parse(e.window_end!) - now.getTime() <= ENDING_SOON_DAYS * DAY_MS) totals.endingSoon++;
      }
    }
  }
  return totals;
}

/** Null when they couldn't be read: unknown is not zero. */
export async function loadEngagementTotals(admin: SupabaseClient, now: Date = new Date()): Promise<EngagementTotals | null> {
  const read = await readAllRows<Row>(() => admin.from("engagements").select("id, state, window_start, window_end, expires_at").not("state", "in", "(closed,aborted)"));
  if (read.ok) return engagementTotals(read.rows, now);
  console.error(`[engagementTotals] couldn't be read: ${read.error.message}`);
  return null;
}
