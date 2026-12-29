// How a sent Lookout report's items are going, for the report page. Apart from
// lookoutItemWork.ts, whose loaders are server code.
import type { FixState } from "./fixState";

export type ItemWorkCounts = { toDo: number; waiting: number; fixed: number; accepted: number; other: number; unknown: number };

/** "Other": not affected, or gone with nothing to show that a fix is why. Neither is a fix. */
export function countItemWork(items: ReadonlyArray<{ state: FixState | null }>): ItemWorkCounts {
  const n = (...states: Array<FixState | null>) => items.filter((i) => states.includes(i.state)).length;
  return { toDo: n("open", "assigned", "in_progress"), waiting: n("fixed_unchecked"), fixed: n("confirmed_fixed"), accepted: n("risk_accepted"), other: n("not_affected", "no_longer_seen"), unknown: n(null) };
}
